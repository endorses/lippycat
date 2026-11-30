//go:build hunter || all

package hunter

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type diagnosticRTPForwarder struct {
	owner *Hunter
	seen  capture.PacketInfo
	proof []byte
	local *pipeline.LocalSelectionProof
	err   error
}

func (f *diagnosticRTPForwarder) ForwardPacketWithMetadata(packet gopacket.Packet, metadata *data.PacketMetadata, iface string, link layers.LinkType) error {
	return f.owner.ForwardPacketWithMetadata(packet, metadata, iface, link)
}

func (f *diagnosticRTPForwarder) ForwardPacketInfoWithSelectionChecks(info capture.PacketInfo, metadata *data.PacketMetadata, direct, inherited []string, proof []byte, association, current func() bool, local *pipeline.LocalSelectionProof) error {
	f.seen, f.proof, f.local = info, append([]byte(nil), proof...), local
	f.err = f.owner.ForwardPacketInfoWithSelectionChecks(info, metadata, direct, inherited, proof, association, current, local)
	return f.err
}

func TestRemoteRTPWithoutGrantArtifactKeepsOpaqueRefusalAtRealProducer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	owner := mediaRuleHunterFixture(t)
	collector := stats.New()
	handoffs := 0
	manager := forwarding.New(forwarding.Config{HunterID: "edge", BatchSize: 8, ValidateRemoteMedia: owner.remoteMediaSelectionCurrent, BatchSink: func(*pipeline.PacketBatch) error { handoffs++; return nil }}, collector, nil, ctx, nil)
	t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	manager.SetApplicationFilter(af)
	owner.packetProducer, owner.statsCollector, owner.applicationFilter = manager, collector, af
	rule := currentMediaRule()
	require.Empty(t, rule.Call.SelectionGrants, "ordinary processor media has no serialized capture-grant artifact")
	control, err := owner.mediaRules.store.StartSession("receiver", rule.Session)
	require.NoError(t, err)
	require.NoError(t, owner.mediaRules.store.ApplySnapshot(control, 1, []mediarules.Rule{rule}))
	packet := mediaRuleTestPacket(t)
	captured := time.Unix(1700000000, 123)
	packet.Metadata().Timestamp = captured
	packet.Metadata().CaptureLength, packet.Metadata().Length = len(packet.Data()), len(packet.Data())
	original := capture.PacketInfo{Packet: packet, Interface: "first", LinkType: layers.LinkTypeRaw}
	association, ok := owner.mediaRules.ResolveMedia(packet, original.Interface)
	require.True(t, ok)
	require.Empty(t, association.CaptureSelectionProof)
	forwarder := &diagnosticRTPForwarder{owner: owner}
	tracker := voip.NewCallTracker()
	t.Cleanup(tracker.Shutdown)
	buffer := voip.NewBufferManager(time.Minute, 8)
	t.Cleanup(buffer.Close)
	handler := voip.NewUDPPacketHandler(tracker, forwarder, buffer)
	t.Cleanup(handler.Close)
	require.NoError(t, handler.SetCapturePolicies(voip.CapturePolicies{Signalling: voip.SignallingNone, Media: voip.MediaProcessor}, owner.mediaRules))
	require.True(t, handler.HandleUDPPacket(original, packet.TransportLayer().(*layers.UDP)))
	require.NoError(t, forwarder.err)
	require.True(t, forwarder.seen.SelectionRevalidationOpaque, "the real remote RTP branch marks its copied local record before the gateway")
	require.False(t, original.SelectionRevalidationOpaque, "caller-owned original facts are not rewritten")
	require.Equal(t, packet.Data(), forwarder.seen.Packet.Data())
	require.Equal(t, captured, forwarder.seen.Packet.Metadata().Timestamp)
	require.Empty(t, forwarder.proof)
	require.NotNil(t, forwarder.local)
	require.Equal(t, association.MediaSelectionToken, forwarder.local.RemoteMedia)
	require.Zero(t, collector.GetDropped())
	// This changes exactly the real resolver that the captured continuing
	// callback consults; the original queued packet remains otherwise unchanged.
	require.NoError(t, owner.mediaRules.store.ApplyDelta(control, 2, nil, []string{rule.ID}))
	manager.SendBatch()
	manager.SendBatch()
	require.Zero(t, handoffs)
	require.EqualValues(t, 1, collector.GetDropped())
	require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts(), "opaque remote rule/session failure is generic-only")
}

type queuedMediaClock struct{ *manualclock.Clock }

func (c queuedMediaClock) Elapsed() time.Duration { return c.Now().Sub(time.Unix(1, 0)) }

func TestRemoteRTPOriginalRuleLifetimeAtQueuedHandoff(t *testing.T) {
	for _, tier := range []string{"memory", "disk"} {
		for _, update := range []string{"unchanged", "renewed", "unrelated", "withdrawn", "re-added", "attribution changed", "ambiguous", "expired", "reconnected"} {
			t.Run(tier+"/"+update, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				owner := mediaRuleHunterFixture(t)
				runtime := owner.mediaRules
				require.NoError(t, runtime.store.Close())
				clock := queuedMediaClock{manualclock.New()}
				config := runtime.settings.StoreConfig("receiver", "edge", []mediaadmission.DomainID{0}, nil)
				config.Clock = clock
				store, err := mediarules.New(config)
				require.NoError(t, err)
				runtime.store = store
				rule := currentMediaRule()
				rule.NotBefore, rule.ExpiresAt = clock.Now().Add(-time.Second), clock.Now().Add(time.Minute)
				control, err := store.StartSession("receiver", rule.Session)
				require.NoError(t, err)
				require.NoError(t, store.ApplySnapshot(control, 1, []mediarules.Rule{rule}))

				collector := stats.New()
				queue := make(chan *pipeline.PacketBatch, 1)
				forwardingConfig := forwarding.Config{HunterID: "edge", BatchSize: 8, DeferAdmission: true, ValidateRemoteMedia: owner.remoteMediaSelectionCurrent}
				if tier == "disk" {
					queue = make(chan *pipeline.PacketBatch)
					forwardingConfig.DiskBufferEnabled = true
					forwardingConfig.DiskBufferDir = t.TempDir()
					forwardingConfig.DiskBufferMaxSize = 1 << 20
				}
				manager := forwarding.New(forwardingConfig, collector, nil, ctx, queue)
				t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
				filter, err := NewApplicationFilter(nil)
				require.NoError(t, err)
				t.Cleanup(filter.Close)
				manager.SetApplicationFilter(filter)
				owner.packetProducer, owner.statsCollector, owner.applicationFilter = manager, collector, filter
				forwarder := &diagnosticRTPForwarder{owner: owner}
				tracker := voip.NewCallTracker()
				t.Cleanup(tracker.Shutdown)
				buffers := voip.NewBufferManager(time.Minute, 8)
				t.Cleanup(buffers.Close)
				handler := voip.NewUDPPacketHandler(tracker, forwarder, buffers)
				t.Cleanup(handler.Close)
				require.NoError(t, handler.SetCapturePolicies(voip.CapturePolicies{Signalling: voip.SignallingNone, Media: voip.MediaProcessor}, runtime))
				packet := mediaRuleTestPacket(t)
				packet.Metadata().Timestamp = clock.Now()
				info := capture.PacketInfo{Packet: packet, Interface: "first", LinkType: layers.LinkTypeRaw}
				require.True(t, handler.HandleUDPPacket(info, packet.TransportLayer().(*layers.UDP)))
				require.NoError(t, forwarder.err)
				require.NotNil(t, forwarder.local)
				require.NotZero(t, forwarder.local.RemoteMedia)
				manager.SendBatch()
				require.Zero(t, collector.GetDropped(), "the original rule is current when the packet enters the queue")

				switch update {
				case "renewed":
					rule.Revision = 2
					rule.ExpiresAt = rule.ExpiresAt.Add(time.Second)
					require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{rule}, nil))
				case "unrelated", "ambiguous":
					other := currentMediaRule()
					other.ID, other.Call.CallID, other.Revision = "other", "other-call", 2
					other.NotBefore, other.ExpiresAt = rule.NotBefore, rule.ExpiresAt
					if update == "unrelated" {
						other.Endpoints[0].Key.Port++
					}
					require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{other}, nil))
				case "withdrawn", "re-added":
					require.NoError(t, store.ApplyDelta(control, 2, nil, []string{rule.ID}))
					if update == "re-added" {
						// A complete snapshot can reuse the exact former rule revision.
						require.NoError(t, store.ApplySnapshot(control, 3, []mediarules.Rule{rule}))
					}
				case "attribution changed":
					rule.Revision = 2
					rule.Call.FilterIDs = []string{"replacement"}
					require.NoError(t, store.ApplyDelta(control, 2, []mediarules.Rule{rule}, nil))
				case "expired":
					clock.Advance(time.Minute)
				case "reconnected":
					control, err = store.StartSession("receiver", rule.Session)
					require.NoError(t, err)
					require.NoError(t, store.ApplySnapshot(control, 1, []mediarules.Rule{rule}))
				}
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
				manager.SetStream(stream)
				manager.ReleaseAdmission()
				wait, stop := context.WithTimeout(ctx, 5*time.Second)
				defer stop()
				require.NoError(t, manager.WaitDelivery(wait))
				if update == "unchanged" || update == "renewed" || update == "unrelated" {
					require.Len(t, stream.sent, 1)
					batch := <-stream.sent
					require.Len(t, batch.Packets, 1)
					actual := batch.Packets[0]
					require.Equal(t, packet.Data(), actual.Data)
					require.Equal(t, packet.Metadata().Timestamp.UnixNano(), actual.TimestampNs)
					require.Equal(t, "call", actual.GetMetadata().GetSip().GetCallId())
					require.Equal(t, []string{"selected"}, actual.MatchedFilterIds)
					require.Equal(t, []string{"selected"}, actual.InheritedMatchedFilterIds)
					require.Empty(t, actual.DirectMatchedFilterIds)
					require.Empty(t, actual.CaptureSelectionProof)
					require.Nil(t, actual.LearnedCaptureEvidence)
					require.Zero(t, collector.GetDropped())
				} else {
					require.Empty(t, stream.sent)
					require.EqualValues(t, 1, collector.GetDropped())
					require.EqualValues(t, 1, collector.GetQueuedBoundaryRefusedPacketProducts())
				}
				require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts())
			})
		}
	}
}

func TestOpaqueSelectionClassificationIsLocalAcrossConversionAndWire(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(map[bool]string{false: "live", true: "offline"}[offline], func(t *testing.T) {
			packet := mediaRuleTestPacket(t)
			packet.Metadata().Timestamp = time.Unix(1700000000, 0)
			packet.Metadata().CaptureLength, packet.Metadata().Length = len(packet.Data()), len(packet.Data())
			info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, SelectionRevalidationOpaque: true}
			if offline {
				info.SourcePath = "/supplied/input.pcap"
			}
			envelope := (&Hunter{}).convertPacket(info)
			require.True(t, envelope.SelectionRevalidationOpaque)
			require.True(t, captureadapter.ToPacketInfo(envelope).SelectionRevalidationOpaque)
			wire, err := grpcadapter.ToCapturedPacket(envelope)
			require.NoError(t, err)
			restored, err := grpcadapter.FromCapturedPacket(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
			require.NoError(t, err)
			require.False(t, restored.SelectionRevalidationOpaque, "RPC and disk packet encodings cannot restore this local classification")
			require.False(t, captureadapter.ToPacketInfo(restored).SelectionRevalidationOpaque)
			encoded, err := json.Marshal(info)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "SelectionRevalidationOpaque")
			for _, value := range []reflect.Type{reflect.TypeOf(info), reflect.TypeOf(envelope).Elem()} {
				field, ok := value.FieldByName("SelectionRevalidationOpaque")
				require.True(t, ok)
				require.Equal(t, "-", field.Tag.Get("json"))
				require.Equal(t, "-", field.Tag.Get("yaml"))
			}
			captureadapter.ResetFromPacketInfo(envelope, capture.PacketInfo{})
			require.False(t, envelope.SelectionRevalidationOpaque, "borrowed reuse clears a previous diagnostic marker")
		})
	}
}
