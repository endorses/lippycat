//go:build all

package hunter

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Restrict the adapter to the public PacketForwarder interfaces being tested;
// source-generation fencing is tested independently by capture-owner tests.
type voipQueuedForwarder struct{ owner *Hunter }

func (f voipQueuedForwarder) ForwardPacketWithMetadata(p gopacket.Packet, m *data.PacketMetadata, i string, l layers.LinkType) error {
	return f.owner.ForwardPacketWithMetadata(p, m, i, l)
}
func (f voipQueuedForwarder) ForwardPacketInfoWithLocalSelection(p capture.PacketInfo, m *data.PacketMetadata, d, i []string, s []byte, c func() bool, l *pipeline.LocalSelectionProof) error {
	return f.owner.ForwardPacketInfoWithLocalSelection(p, m, d, i, s, c, l)
}
func (f voipQueuedForwarder) LocalSignallingSelectionProof() *pipeline.LocalSelectionProof {
	return f.owner.LocalSignallingSelectionProof()
}

func queuedVoIPSIP(method, user string) []byte {
	return []byte(fmt.Sprintf("%s sip:bob@example.test SIP/2.0\r\nFrom: <sip:%s@example.test>;tag=original\r\nTo: <sip:bob@example.test>;tag=peer\r\nCall-ID: queued-lifetime\r\nCSeq: 1 %s\r\nContent-Length: 0\r\n\r\n", method, user, method))
}

func TestHunterQueuedRemoteSignallingRequiresOriginalRuleLifetime(t *testing.T) {
	for _, update := range []string{"renew", "equivalent peer", "remove and re-add"} {
		t.Run(update, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			owner := mediaRuleHunterFixture(t)
			rule := currentMediaRule()
			rule.Call.CallID, rule.Call.FromTag, rule.Call.ToTag = "queued-lifetime", "original", "peer"
			rule.Call.FilterIDs = []string{"selected", "other"}
			store := owner.mediaRules.store
			control, err := store.StartSession(rule.Session.ProcessorID, rule.Session)
			require.NoError(t, err)
			require.NoError(t, store.ApplySnapshot(control, 1, []mediarules.Rule{rule}))
			collector := stats.New()
			queue := make(chan *pipeline.PacketBatch, 3)
			manager := forwarding.New(forwarding.Config{BatchSize: 1, DeferAdmission: true, ValidateRemoteSignalling: owner.remoteSignallingSelectionCurrent}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "direct", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "direct"}}))
			manager.SetApplicationFilter(af)
			owner.packetProducer, owner.applicationFilter, owner.statsCollector = manager, af, collector
			buffers := voip.NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			tracker := voip.NewCallTracker()
			t.Cleanup(tracker.Shutdown)
			handler := voip.NewHunterForwardHandler(tracker, voipQueuedForwarder{owner}, buffers)
			t.Cleanup(handler.Close)
			handler.SetApplicationFilter(af)
			require.NoError(t, handler.SetCapturePolicies(voip.CapturePolicies{Signalling: voip.SignallingMatched, Media: voip.MediaProcessor}, owner.mediaRules))
			nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 2})
			tf := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
			for i, user := range []string{"remote", "direct"} {
				require.True(t, handler.HandleSIPMessageAt(queuedVoIPSIP("BYE", user), rule.Call.CallID, "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
				require.Eventually(t, func() bool { return len(queue) == i+1 }, time.Second, time.Millisecond)
			}
			if update == "renew" {
				rule.Revision++
				rule.ExpiresAt = rule.ExpiresAt.Add(time.Second)
				require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{rule}, nil))
			} else if update == "equivalent peer" {
				peer := rule
				peer.ID, peer.Revision = "another", 2
				peer.Call.FilterIDs = []string{"other", "selected"}
				require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{peer}, nil))
			} else {
				require.NoError(t, store.ApplyDelta(control, 2, nil, []string{rule.ID}))
				require.NoError(t, store.ApplySnapshot(control, 3, []mediarules.Rule{rule}))
			}
			stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 3)}
			manager.SetStream(stream)
			manager.ReleaseAdmission()
			wait, stop := context.WithTimeout(ctx, 5*time.Second)
			defer stop()
			require.NoError(t, manager.WaitDelivery(wait))
			if update != "remove and re-add" {
				require.Len(t, stream.sent, 2)
				for range 2 {
					require.ElementsMatch(t, []string{"selected", "other"}, (<-stream.sent).Packets[0].InheritedMatchedFilterIds)
				}
			} else {
				require.Len(t, stream.sent, 1)
				packet := (<-stream.sent).Packets[0]
				require.Equal(t, []string{"direct"}, packet.MatchedFilterIds)
				require.Empty(t, packet.InheritedMatchedFilterIds)
			}
		})
	}
}
func TestVoIPInheritedAlternativesReachRealQueueWithOriginalLifetimes(t *testing.T) {
	for _, change := range []string{"partial", "equivalent", "remove-readd", "replacement"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			collector := stats.New()
			queue := make(chan *pipeline.PacketBatch, 4)
			manager := forwarding.New(forwarding.Config{BatchSize: 1, DeferAdmission: true, SendTimeout: time.Second}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			original := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}
			survivor := proto.Clone(original).(*management.Filter)
			survivor.Id = "survivor"
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{original, survivor}))
			manager.SetApplicationFilter(af)
			owner := &Hunter{packetProducer: manager, applicationFilter: af, statsCollector: collector, ctx: ctx, config: Config{VoIPMode: true}}
			buffers := voip.NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			tracker := voip.NewCallTracker()
			t.Cleanup(tracker.Shutdown)
			handler := voip.NewHunterForwardHandler(tracker, voipQueuedForwarder{owner}, buffers)
			t.Cleanup(handler.Close)
			handler.SetApplicationFilter(af)
			nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 2})
			tf := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
			require.True(t, handler.HandleSIPMessageAt(queuedVoIPSIP("INVITE", "alice"), "queued-lifetime", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
			require.Eventually(t, func() bool { return len(queue) == 1 }, time.Second, time.Millisecond)
			require.True(t, handler.HandleSIPMessageAt(queuedVoIPSIP("BYE", "carol"), "queued-lifetime", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
			require.Eventually(t, func() bool { return len(queue) == 2 }, time.Second, time.Millisecond)
			require.NoError(t, manager.ApplySelectionPolicy(func() error {
				switch change {
				case "partial":
					return af.UpdateFiltersChecked([]*management.Filter{survivor})
				case "equivalent":
					original.Revision++
					original.Description = "latest metadata"
					return af.UpdateFiltersChecked([]*management.Filter{original, survivor})
				case "remove-readd":
					if err := af.UpdateFiltersChecked(nil); err != nil {
						return err
					}
					return af.UpdateFiltersChecked([]*management.Filter{original, survivor})
				default:
					replacement := proto.Clone(original).(*management.Filter)
					replacement.Pattern = "carol"
					return af.UpdateFiltersChecked([]*management.Filter{replacement})
				}
			}))
			stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 4)}
			manager.SetStream(stream)
			manager.ReleaseAdmission()
			if change == "remove-readd" || change == "replacement" {
				require.Eventually(t, func() bool { return collector.GetDropped() == 2 }, time.Second, time.Millisecond)
				require.Empty(t, stream.sent)
				return
			}
			var bye *data.CapturedPacket
			for range 2 {
				select {
				case batch := <-stream.sent:
					require.Len(t, batch.Packets, 1)
					if batch.Packets[0].GetMetadata().GetSip().GetMethod() == "BYE" {
						bye = batch.Packets[0]
					}
				case <-time.After(time.Second):
					t.Fatal("original selected VoIP record not sent")
				}
			}
			require.NotNil(t, bye)
			require.Empty(t, bye.DirectMatchedFilterIds, "BYE user did not directly match original alice rules")
			if change == "partial" {
				require.Equal(t, []string{"survivor"}, bye.InheritedMatchedFilterIds)
				require.Equal(t, []string{"survivor"}, bye.MatchedFilterIds)
			} else {
				require.ElementsMatch(t, []string{"original", "survivor"}, bye.InheritedMatchedFilterIds)
			}
		})
	}
}

func TestVoIPSourceSignallingTokenIsDetachedAndDoesNotMintOrdinarySelection(t *testing.T) {
	owner, err := New(Config{HunterID: "source-all", ProcessorAddr: "processor:55555", VoIPMode: true, VoIPSignallingPolicy: "all"})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
	first := owner.LocalSignallingSelectionProof()
	require.NotNil(t, first)
	require.NotEqual(t, [32]byte{}, first.SourcePolicy)
	original := first.SourcePolicy
	first.SourcePolicy[0] ^= 0xff
	require.Equal(t, original, owner.LocalSignallingSelectionProof().SourcePolicy)
	require.Empty(t, first.Direct)
	require.Empty(t, first.Owners)
	require.Nil(t, (&Hunter{}).LocalSignallingSelectionProof())
}

func TestVoIPSIPAllReachesRealQueueIndependentlyOfOrdinaryReplacement(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 2)
	token := [32]byte{7}
	manager := forwarding.New(forwarding.Config{BatchSize: 1, DeferAdmission: true, SendTimeout: time.Second, SignallingSelectionToken: token}, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "unmatched", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "nobody"}}))
	manager.SetApplicationFilter(af)
	owner := &Hunter{packetProducer: manager, applicationFilter: af, statsCollector: collector, ctx: ctx, config: Config{VoIPMode: true, VoIPSignallingPolicy: "all"}, signallingSelectionToken: token}
	buffers := voip.NewBufferManager(time.Minute, 10)
	t.Cleanup(buffers.Close)
	tracker := voip.NewCallTracker()
	t.Cleanup(tracker.Shutdown)
	handler := voip.NewHunterForwardHandler(tracker, voipQueuedForwarder{owner}, buffers)
	t.Cleanup(handler.Close)
	handler.SetApplicationFilter(af)
	require.NoError(t, handler.SetCapturePolicies(voip.CapturePolicies{Signalling: voip.SignallingAll, Media: voip.MediaLocal}, nil))
	nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 2})
	tf := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
	require.True(t, handler.HandleSIPMessageAt(queuedVoIPSIP("INVITE", "alice"), "queued-lifetime", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now()))
	require.Eventually(t, func() bool { return len(queue) == 1 }, time.Second, time.Millisecond)
	require.NoError(t, manager.ApplySelectionPolicy(func() error { return af.UpdateFiltersChecked(nil) }))
	stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
	manager.SetStream(stream)
	manager.ReleaseAdmission()
	select {
	case batch := <-stream.sent:
		require.Len(t, batch.Packets, 1)
		require.Empty(t, batch.Packets[0].MatchedFilterIds)
		require.Empty(t, batch.Packets[0].DirectMatchedFilterIds)
		require.Empty(t, batch.Packets[0].InheritedMatchedFilterIds)
	case <-time.After(time.Second):
		t.Fatal("configured source SIP-all authority was lost with ordinary selectors")
	}
}

// Exercise the new adapter through the actual hunter producer, while keeping the
// older adapter above available to qualify conservative compatibility behavior.
type selectionChecksQueuedForwarder struct {
	voipQueuedForwarder
	accepted chan error
}

func (f selectionChecksQueuedForwarder) ForwardPacketInfoWithSelectionChecks(p capture.PacketInfo, m *data.PacketMetadata, d, i []string, s []byte, a, c func() bool, l *pipeline.LocalSelectionProof) error {
	err := f.owner.ForwardPacketInfoWithSelectionChecks(p, m, d, i, s, a, c, l)
	f.accepted <- err
	return err
}
func TestHunterAdmittedInheritedSIPSurvivesAnalysisExpiryOnlyWithOriginalRule(t *testing.T) {
	for _, replace := range []bool{false, true} {
		t.Run(fmt.Sprint("replace=", replace), func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			collector := stats.New()
			var accepted []*pipeline.PacketBatch
			manager := forwarding.New(forwarding.Config{BatchSize: 10, BatchSink: func(batch *pipeline.PacketBatch) error { accepted = append(accepted, batch); return nil }}, collector, nil, ctx, nil)
			t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			original := &management.Filter{Id: "original", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{original}))
			manager.SetApplicationFilter(af)
			owner := &Hunter{packetProducer: manager, applicationFilter: af, statsCollector: collector, ctx: ctx, config: Config{VoIPMode: true}}
			clock := observationclock.NewReplay()
			at := time.Unix(1000, 0)
			clock.Advance(at)
			buffers := voip.NewBufferManagerWithObservationClock(time.Minute, 10, clock)
			t.Cleanup(buffers.Close)
			tracker := voip.NewCallTracker()
			t.Cleanup(tracker.Shutdown)
			forwarder := selectionChecksQueuedForwarder{voipQueuedForwarder{owner}, make(chan error, 2)}
			handler := voip.NewHunterForwardHandler(tracker, forwarder, buffers)
			t.Cleanup(handler.Close)
			handler.SetApplicationFilter(af)
			nf := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 2})
			tf := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
			for _, request := range []struct{ method, user string }{{"INVITE", "alice"}, {"BYE", "carol"}} {
				require.True(t, handler.HandleSIPMessageAt(queuedVoIPSIP(request.method, request.user), "queued-lifetime", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, at))
				select {
				case err := <-forwarder.accepted:
					require.NoError(t, err)
				case <-time.After(time.Second):
					t.Fatal("SIP did not reach producer admission")
				}
				if request.method == "INVITE" {
					manager.SendBatch()
				}
			}
			buffers.AdvanceObservation(at.Add(25 * time.Hour))
			require.False(t, buffers.IsCallMatched("queued-lifetime"))
			if replace {
				require.NoError(t, af.UpdateFiltersChecked(nil))
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{original}))
			}
			manager.SendBatch()
			if replace {
				require.Len(t, accepted, 1)
				require.EqualValues(t, 1, collector.GetDropped())
				return
			}
			require.Len(t, accepted, 2)
			var metadata data.PacketMetadata
			require.NoError(t, proto.Unmarshal(accepted[1].Packets[0].Metadata.Payload, &metadata))
			require.Equal(t, "BYE", metadata.GetSip().GetMethod())
			require.Empty(t, accepted[1].Packets[0].DirectMatchedFilterIDs)
			require.Equal(t, []string{"original"}, accepted[1].Packets[0].InheritedMatchedFilterIDs)
		})
	}
}
