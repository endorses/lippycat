//go:build hunter || all

package hunter

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type queuedSelectionStream struct {
	data.DataService_StreamPacketsClient
	ctx  context.Context
	sent chan *data.PacketBatch
}

func TestRetainedProtocolQueuePreservesAllOwnerExpression(t *testing.T) {
	for _, protocol := range []string{"http", "mail"} {
		for _, change := range []string{"one-owner-revoked", "disjoint-alternatives-survive"} {
			t.Run(protocol+"/"+change, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				collector := stats.New()
				manager := forwarding.New(forwarding.Config{BatchSize: 8, DeferAdmission: true}, collector, nil, ctx, make(chan *pipeline.PacketBatch, 4))
				t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
				af, err := NewApplicationFilter(nil)
				require.NoError(t, err)
				filters := mailGroupFilters()
				require.NoError(t, af.UpdateFiltersChecked(filters))
				manager.SetApplicationFilter(af)
				h := &Hunter{config: Config{HunterID: "queue-owner"}, applicationFilter: af, packetProducer: manager}
				owners := []capturepolicy.FilterSelectionProof{mailGroupProof(t, af, "a", "common"), mailGroupProof(t, af, "b", "common")}
				packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
				info := capture.PacketInfo{Packet: packet, Interface: "eth0"}
				releases := 0
				if protocol == "http" {
					err = h.forwardSelectedHTTPPacket(info, nil, httpPacketSelection{owners: owners}, nil, func() { releases++ })
				} else {
					err = h.forwardSelectedEmailPacket(info, nil, mailPacketSelection{owners: owners}, nil, func() { releases++ })
				}
				require.NoError(t, err)
				manager.SendBatch()
				require.Equal(t, 1, releases)
				require.NoError(t, manager.ApplySelectionPolicy(func() error {
					retained := []*management.Filter{filters[1]}
					if change == "disjoint-alternatives-survive" {
						retained = append(retained, filters[0])
					}
					return af.UpdateFiltersChecked(retained)
				}))
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
				manager.SetStream(stream)
				manager.ReleaseAdmission()
				if change == "one-owner-revoked" {
					require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, time.Second, time.Millisecond)
					require.Empty(t, stream.sent)
				} else {
					select {
					case batch := <-stream.sent:
						require.Len(t, batch.Packets, 1)
						require.Empty(t, batch.Packets[0].MatchedFilterIds, "disjoint owner alternatives cannot claim whole-original attribution")
					case <-time.After(time.Second):
						t.Fatal("every original owner still has a surviving alternative")
					}
				}
			})
		}
	}
}

type blockedQueuedSelectionStream struct {
	*queuedSelectionStream
	release chan struct{}
}

func (s *blockedQueuedSelectionStream) Send(batch *data.PacketBatch) error {
	if err := s.queuedSelectionStream.Send(batch); err != nil {
		return err
	}
	select {
	case <-s.release:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func TestAdmittedOrdinarySendDoesNotHoldPublicationFenceDuringTransport(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := stats.New()
	manager := forwarding.New(forwarding.Config{BatchSize: 8, DeferAdmission: true, SendTimeout: time.Minute}, collector, nil, ctx, make(chan *pipeline.PacketBatch, 1))
	t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	filter := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}
	af.UpdateFilters([]*management.Filter{filter})
	manager.SetApplicationFilter(af)
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	_, ids, proof := af.MatchPacketWithSelectionProof(packet)
	_, err = manager.AddObservedPacket(&pipeline.PacketEnvelope{Data: packet.Data(), LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}, MatchedFilterIDs: ids})
	require.NoError(t, err)
	manager.SendBatch()
	stream := &blockedQueuedSelectionStream{queuedSelectionStream: &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}, release: make(chan struct{})}
	manager.SetStream(stream)
	manager.ReleaseAdmission()
	select {
	case <-stream.sent:
	case <-time.After(time.Second):
		t.Fatal("send did not enter transport")
	}
	published := make(chan error, 1)
	go func() {
		published <- manager.ApplySelectionPolicy(func() error { return af.UpdateFiltersChecked(nil) })
	}()
	select {
	case err := <-published:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("network Send held publication fence")
	}
	require.Zero(t, collector.GetForwarded())
	close(stream.release)
	require.Eventually(t, func() bool { return collector.GetForwarded() == 1 }, time.Second, time.Millisecond, "already admitted send precedes the later publication")
}

func TestOrdinarySelectionIsCheckedAfterSlowDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	clock := manualclock.New()
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 2)
	manager := forwarding.New(forwarding.Config{BatchSize: 8, DeferAdmission: true, Clock: clock, SlowSendInterval: time.Second}, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	filter := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}
	af.UpdateFilters([]*management.Filter{filter})
	manager.SetApplicationFilter(af)
	stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 2)}
	manager.SetStream(stream)
	manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
	queue <- &pipeline.PacketBatch{Sequence: 1}
	manager.ReleaseAdmission()
	select {
	case <-stream.sent:
	case <-time.After(time.Second):
		t.Fatal("first admission did not occur")
	}
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	_, ids, proof := af.MatchPacketWithSelectionProof(packet)
	_, err = manager.AddObservedPacket(&pipeline.PacketEnvelope{Data: packet.Data(), LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}, MatchedFilterIDs: ids})
	require.NoError(t, err)
	manager.SendBatch()
	select {
	case <-clock.Scheduled:
	case <-time.After(time.Second):
		t.Fatal("packet did not enter pacing wait")
	}
	require.NoError(t, manager.ApplySelectionPolicy(func() error {
		filter.Id = "new-predicate"
		return af.UpdateFiltersChecked([]*management.Filter{filter})
	}))
	require.Eventually(t, func() bool { return clock.AdvanceIfScheduled(time.Second) }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, time.Second, time.Millisecond)
	require.Empty(t, stream.sent, "a predicate introduced during pacing cannot rescue the original")
}

func TestOrdinaryFinalIntersectionPrecedesAuthorityAttributionCheck(t *testing.T) {
	for _, invalidArtifact := range []bool{false, true} {
		t.Run(map[bool]string{false: "partial-authority-withdrawal", true: "invalid-artifact-cannot-fallback"}[invalidArtifact], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := stats.New()
			queue := make(chan *pipeline.PacketBatch, 1)
			authorized := map[string]bool{"original": true, "survivor": true}
			checked := make(chan []string, 1)
			manager := forwarding.New(forwarding.Config{BatchSize: 8, DeferAdmission: true, RequireCaptureProvenance: true, ValidateCaptureSelection: func(env *pipeline.PacketEnvelope) bool {
				checked <- append([]string(nil), env.MatchedFilterIDs...)
				if len(env.CaptureSelectionProof) != 0 {
					return false
				}
				if len(env.MatchedFilterIDs) == 0 {
					return false
				}
				for _, id := range env.MatchedFilterIDs {
					if !authorized[id] {
						return false
					}
				}
				return true
			}}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			first := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}
			second := proto.Clone(first).(*management.Filter)
			second.Id = "survivor"
			af.UpdateFilters([]*management.Filter{first, second})
			manager.SetApplicationFilter(af)
			packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
			_, ids, proof := af.MatchPacketWithSelectionProof(packet)
			env := &pipeline.PacketEnvelope{Data: packet.Data(), MatchedFilterIDs: ids, LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}}
			if invalidArtifact {
				env.CaptureSelectionProof = []byte("rejected-by-independent-proof-owner")
			}
			// This is already selected queued work, not a new capture admission.
			queue <- &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{env}}
			require.NoError(t, manager.ApplySelectionPolicy(func() error {
				delete(authorized, "original")
				return af.UpdateFiltersChecked([]*management.Filter{second})
			}))
			stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
			manager.SetStream(stream)
			manager.ReleaseAdmission()
			select {
			case checkedIDs := <-checked:
				require.Equal(t, []string{"survivor"}, checkedIDs, "authority checks only original surviving alternatives")
			case <-time.After(time.Second):
				t.Fatal("authority owner was not consulted")
			}
			if invalidArtifact {
				require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, time.Second, time.Millisecond)
				require.Empty(t, stream.sent)
			} else {
				select {
				case batch := <-stream.sent:
					require.Equal(t, []string{"survivor"}, batch.Packets[0].MatchedFilterIds)
				case <-time.After(time.Second):
					t.Fatal("still-authorized original alternative was over-rejected")
				}
			}
		})
	}
}

func TestAsyncOrdinaryAdmissionIntersectsOriginalAlternatives(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	manager := forwarding.New(forwarding.Config{BatchSize: 8, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, ctx, nil)
	t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	first := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}
	second := proto.Clone(first).(*management.Filter)
	second.Id = "survivor"
	af.UpdateFilters([]*management.Filter{first, second})
	manager.SetApplicationFilter(af)
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	_, ids, proof := af.MatchPacketWithSelectionProof(packet)
	env := &pipeline.PacketEnvelope{Data: packet.Data(), MatchedFilterIDs: ids, LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}}
	// The original was retained by an asynchronous owner before publication.
	require.NoError(t, manager.ApplySelectionPolicy(func() error { return af.UpdateFiltersChecked([]*management.Filter{second}) }))
	_, err = manager.AddObservedPacket(env)
	require.NoError(t, err)
	require.Equal(t, []string{"survivor"}, env.MatchedFilterIDs, "admission itself must remove withdrawn original alternatives")
	require.Equal(t, []string{"survivor"}, env.DirectMatchedFilterIDs)
}

func (s *queuedSelectionStream) Send(batch *data.PacketBatch) error {
	s.sent <- proto.Clone(batch).(*data.PacketBatch)
	return nil
}
func (s *queuedSelectionStream) CloseSend() error         { return nil }
func (s *queuedSelectionStream) Context() context.Context { return s.ctx }

func TestOrdinaryQueueFinalAdmissionUsesOriginalLifetimes(t *testing.T) {
	for _, storage := range []string{"memory", "disk"} {
		for _, change := range []string{"remove-readd", "new-predicate", "equivalent", "partial"} {
			t.Run(storage+"/"+change, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				collector := stats.New()
				queue := make(chan *pipeline.PacketBatch, 4)
				cfg := forwarding.Config{BatchSize: 8, DeferAdmission: true, SendTimeout: time.Second}
				if storage == "disk" {
					queue = make(chan *pipeline.PacketBatch)
					cfg.DiskBufferEnabled = true
					cfg.DiskBufferDir = t.TempDir()
					cfg.DiskBufferMaxSize = 1 << 20
				}
				manager := forwarding.New(cfg, collector, nil, ctx, queue)
				t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
				af, err := NewApplicationFilter(nil)
				require.NoError(t, err)
				filter := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}
				other := proto.Clone(filter).(*management.Filter)
				other.Id = "survivor"
				af.UpdateFilters([]*management.Filter{filter, other})
				manager.SetApplicationFilter(af)
				packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
				matched, ids, proof := af.MatchPacketWithSelectionProof(packet)
				require.True(t, matched)
				releases := 0
				env := &pipeline.PacketEnvelope{Data: packet.Data(), LocalSelection: &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}, MatchedFilterIDs: ids, CurrentCaptureSelection: func() bool { return true }, ReleaseCaptureSelection: func() { releases++ }}
				_, err = manager.AddObservedPacket(env)
				require.NoError(t, err)
				manager.SendBatch()
				require.Equal(t, 1, releases)
				require.Nil(t, env.CurrentCaptureSelection)
				require.NotNil(t, env.LocalSelection, "reservation release must retain value evidence")
				require.NoError(t, manager.ApplySelectionPolicy(func() error {
					switch change {
					case "remove-readd":
						af.UpdateFilters(nil)
						af.UpdateFilters([]*management.Filter{filter, other})
					case "new-predicate":
						replacement := proto.Clone(filter).(*management.Filter)
						replacement.Id = "new"
						af.UpdateFilters([]*management.Filter{replacement})
					case "equivalent":
						filter.Revision++
						filter.Description = "metadata"
						af.UpdateFilters([]*management.Filter{filter, other})
					case "partial":
						af.UpdateFilters([]*management.Filter{other})
					}
					return nil
				}))
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
				manager.SetStream(stream)
				manager.ReleaseAdmission()
				if change == "remove-readd" || change == "new-predicate" {
					require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, time.Second, time.Millisecond)
					require.Empty(t, stream.sent)
				} else {
					select {
					case batch := <-stream.sent:
						require.Len(t, batch.Packets, 1)
						if change == "partial" {
							require.Equal(t, []string{"survivor"}, batch.Packets[0].MatchedFilterIds)
						}
					case <-time.After(time.Second):
						t.Fatal("unchanged original lifetime was not sent")
					}
				}
			})
		}
	}
}

func TestHunterReplacementRevalidatesQueuedOriginalSelection(t *testing.T) {
	original := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}
	survivor := proto.Clone(original).(*management.Filter)
	survivor.Id = "survivor"
	renewal := proto.Clone(original).(*management.Filter)
	renewal.Revision = 2
	renewal.Description = "updated description"
	added := proto.Clone(original).(*management.Filter)
	added.Id = "added"

	for _, tc := range []struct {
		name        string
		policy      [][]*management.Filter
		retainedIDs []string
		freshIDs    []string
	}{
		{"equivalent", [][]*management.Filter{{renewal, survivor}}, []string{"original", "survivor"}, []string{"original", "survivor"}},
		{"partial", [][]*management.Filter{{survivor, added}}, []string{"survivor"}, []string{"added", "survivor"}},
		{"remove and re-add", [][]*management.Filter{nil, {original, survivor}}, nil, []string{"original", "survivor"}},
		{"new predicate", [][]*management.Filter{{added}}, nil, []string{"added"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := New(Config{HunterID: "selection-replacement", ProcessorAddr: "127.0.0.1:55555", Interfaces: []string{"eth0"}, BufferSize: 16, BatchSize: 1, BatchTimeout: time.Hour})
			require.NoError(t, err)
			t.Cleanup(func() {
				h.captureManager.Stop()
				require.NoError(t, h.Close())
			})
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			h.applicationFilter = af
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{original, survivor}))
			require.NoError(t, h.captureManager.PrepareBuffer())
			input := h.captureManager.GetPacketBuffer()

			makeRoute := func() (*forwarding.Manager, *queuedSelectionStream, func()) {
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 2)}
				manager, err := h.CreateForwardingManagerChecked(ctx, stream)
				require.NoError(t, err)
				manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
				var worker sync.WaitGroup
				worker.Add(1)
				go manager.ForwardPackets(&worker)
				retire := sync.OnceFunc(func() {
					cancel()
					worker.Wait()
					manager.Wait()
					require.NoError(t, manager.Close())
				})
				t.Cleanup(retire)
				return manager, stream, retire
			}
			receive := func(stream *queuedSelectionStream, want capture.PacketInfo, ids []string) {
				t.Helper()
				select {
				case batch := <-stream.sent:
					require.Len(t, batch.Packets, 1)
					require.Empty(t, batch.SignedCapturePolicy)
					pkt := batch.Packets[0]
					require.Equal(t, want.Packet.Data(), pkt.Data)
					require.Equal(t, want.Packet.Metadata().Timestamp.UnixNano(), pkt.TimestampNs)
					require.Equal(t, want.Interface, pkt.InterfaceName)
					require.Equal(t, ids, pkt.MatchedFilterIds)
					require.Equal(t, ids, pkt.DirectMatchedFilterIds)
					require.Empty(t, pkt.InheritedMatchedFilterIds)
					require.Empty(t, pkt.CaptureSelectionProof)
					require.Nil(t, pkt.LearnedCaptureEvidence)
				case <-time.After(2 * time.Second):
					t.Fatal("queued selection did not reach the replacement stream")
				}
			}
			inputPacket := func(payload string, at time.Time) capture.PacketInfo {
				pkt := mediaScopePacket(t, false, []byte(payload))
				pkt.Metadata().Timestamp = at
				return capture.PacketInfo{Packet: pkt, LinkType: layers.LinkTypeRaw, Interface: "eth0"}
			}
			drain := func() {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				require.NoError(t, input.Drain(ctx))
			}

			first, oldStream, retireFirst := makeRoute()
			first.ReleaseAdmission()
			now := time.Now()
			retained := inputPacket("retained original", now)
			require.True(t, input.Send(retained))
			drain()
			require.Len(t, h.batchQueue, 1)
			retireFirst()
			require.Len(t, h.batchQueue, 1, "the retired route cannot remove shared memory custody")
			require.Empty(t, oldStream.sent)

			next, newStream, _ := makeRoute()
			for _, policy := range tc.policy {
				require.NoError(t, next.ApplySelectionPolicy(func() error { return af.UpdateFiltersChecked(policy) }))
			}
			next.ReleaseAdmission()
			fresh := inputPacket("fresh original", now.Add(time.Millisecond))
			require.True(t, input.Send(fresh))
			drain()
			require.Len(t, h.batchQueue, 2, "initial PAUSE retains both original products")
			require.Empty(t, newStream.sent)
			next.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
			var rejected uint64
			if tc.retainedIDs != nil {
				receive(newStream, retained, tc.retainedIDs)
			} else {
				rejected = 1
			}
			receive(newStream, fresh, tc.freshIDs)
			require.Equal(t, rejected, h.statsCollector.GetSelectionRevalidationRejectedPacketProducts())
			require.Zero(t, h.statsCollector.GetRetirementDiscards())
			require.Empty(t, newStream.sent)
		})
	}
}
