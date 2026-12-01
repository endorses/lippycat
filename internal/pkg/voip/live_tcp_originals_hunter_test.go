//go:build hunter || all

package voip

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type liveTCPPublication struct {
	packet     capture.PacketInfo
	metadata   *data.PacketMetadata
	provenance packetview.LiveTCPProvenance
	release    func()
}

type recordingLiveTCPForwarder struct {
	recordingHunterForwarder
	ctx       context.Context
	entered   chan string
	allow     chan struct{}
	published chan liveTCPPublication
}

func (f *recordingLiveTCPForwarder) ForwardLiveTCPOriginals(packet capture.PacketInfo, metadata *data.PacketMetadata, provenance packetview.LiveTCPProvenance, _, _ []string, _ []byte, _, _ func() bool, local *pipeline.LocalSelectionProof, release func()) error {
	if local == nil || len(local.Direct) == 0 {
		release()
		return fmt.Errorf("live TCP originals arrived without independent selection")
	}
	f.entered <- metadata.GetSip().GetCallId()
	select {
	case <-f.allow:
		f.published <- liveTCPPublication{packet: packet, metadata: metadata, provenance: provenance, release: release}
		return nil
	case <-f.ctx.Done():
		release()
		return f.ctx.Err()
	}
}

func TestLiveHunterTCPOriginalsOutliveParserAndQueuedSIPDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	f := &recordingLiveTCPForwarder{ctx: ctx, entered: make(chan string, 2), allow: make(chan struct{}), published: make(chan liveTCPPublication, 2)}
	h := NewHunterForwardHandlerWithContext(ctx, TestCallTracker(t), f, nil)
	owner := sipretention.New(0, 0)
	require.NoError(t, h.SetSIPRetention(owner))
	t.Cleanup(func() {
		cancel()
		h.orchestrator.Close()
	})
	h.SetApplicationFilter(&detachedTCPOriginalFilter{hunterIdentityFilter{needle: "live-sip", ids: []string{"retained-sip"}}})
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: "hunter", CaptureEpoch: "native-live", InterfaceName: "eth0", InterfaceIndex: 3, InterfaceIndexKnown: true, LiveHandleIndexKnown: true,
	})
	require.NoError(t, err)
	source := pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, ObservationScope: scope, InterfaceName: "eth0", InterfaceIndex: 3}
	provenance := packetview.LiveTCPProvenance{CaptureEpoch: scope.CaptureEpoch(), PolicyGeneration: 7}

	submit := func(id string) []byte {
		t.Helper()
		message := detachedSIPOptions(id)
		physical := tcpOriginalTestPacket(t, 0, 520, false, message)
		ci := physical.Packet.Metadata().CaptureInfo
		ci.InterfaceIndex = 3
		original, err := packetview.NewOriginalRecord(physical.Packet.Data(), layers.LinkTypeEthernet, ci, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		lease, err := owner.TryReserve(uint64(len(original.Data())), 0)
		require.NoError(t, err)
		group := &tcpOriginalGroup{lease: lease, records: []*packetview.OriginalRecord{original}, ordinals: []uint64{0}, live: provenance}
		group.refs.Store(1)
		borrowed := &TCPContributors{group: group}
		defer borrowed.Release()

		event, err := sharedsip.Parse(message, sharedsip.ParseOptions{Timestamp: ci.Timestamp})
		require.NoError(t, err)
		flow := physical.Packet.NetworkLayer().NetworkFlow()
		transport := physical.Packet.TransportLayer().TransportFlow()
		require.True(t, h.HandleRetainedParsedSIPMessageWithTCPOriginals(message, event, "192.0.2.1:60001", "192.0.2.2:5060", flow, transport, source, nil, borrowed))
		return physical.Packet.Data()
	}
	first := submit("live-sip-first")
	select {
	case id := <-f.entered:
		require.Equal(t, "live-sip-first", id)
	case <-ctx.Done():
		t.Fatal("first original group never entered the live sink")
	}
	second := submit("live-sip-second")
	// The second parser callback retired while the first sink owned its turn.
	// Completing the first handoff now lets the queued second group run.
	close(f.allow)
	for _, want := range []struct {
		id    string
		bytes []byte
	}{{"live-sip-first", first}, {"live-sip-second", second}} {
		select {
		case got := <-f.published:
			require.Equal(t, want.id, got.metadata.GetSip().GetCallId())
			require.Equal(t, provenance, got.provenance)
			require.Equal(t, []uint64{0}, got.packet.TCPOriginalOrdinals)
			require.Len(t, got.packet.TCPOriginals, 1)
			require.Equal(t, want.bytes, got.packet.TCPOriginals[0].Data())
			require.EqualValues(t, 3, capture.CaptureInterfaceIndex(got.packet.Packet))
			require.Zero(t, got.packet.SourcePath)
			got.release()
		case <-ctx.Done():
			t.Fatal("queued SIP group retired before live publication")
		}
	}
	require.NoError(t, h.orchestrator.Drain(ctx))
	require.Zero(t, owner.Snapshot().PayloadBytes)
}
