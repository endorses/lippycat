//go:build hunter || all

package hunter

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterObservationScopeSurvivesConversionAndPacketOnlyCallback(t *testing.T) {
	knownZero, err := observationscope.New(observationscope.Facts{NodeID: "observed-hunter", CaptureEpoch: "capture-1", InterfaceName: "original0", InputFile: "input.pcapng", FileSectionID: 2, FileSectionIDKnown: true, ObservationDomainKnown: true})
	require.NoError(t, err)
	for _, scope := range []observationscope.Scope{{}, knownZero} {
		t.Run(scope.CaptureEpoch(), func(t *testing.T) {
			packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
			capture.StampObservationScope(packet, scope)
			h := &Hunter{}
			converted := h.convertPacket(capture.PacketInfo{Packet: packet, Interface: "callback0"})
			require.Equal(t, scope, converted.Source.ObservationScope)
			require.False(t, converted.Source.ObservationDomainKnown, "scope facts do not manufacture legacy domain authority")

			var batches []*pipeline.PacketBatch
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			producer := forwarding.New(forwarding.Config{BatchSize: 1, BatchSink: func(batch *pipeline.PacketBatch) error { batches = append(batches, batch); return nil }}, stats.New(), nil, ctx, nil)
			t.Cleanup(func() { require.NoError(t, producer.Close()) })
			h.packetProducer = producer
			require.NoError(t, h.ForwardPacketWithCaptureSelectionProof(packet, nil, "callback0", layers.LinkTypeRaw, nil, nil, nil, nil))
			require.Len(t, batches, 1)
			require.Equal(t, scope, batches[0].Packets[0].Source.ObservationScope)
		})
	}
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	other, err := observationscope.New(observationscope.Facts{CaptureEpoch: "packet-stamp"})
	require.NoError(t, err)
	capture.StampObservationScope(packet, other)
	converted := (&Hunter{}).convertPacket(capture.PacketInfo{Packet: packet, ObservationScope: knownZero})
	require.Equal(t, knownZero, converted.Source.ObservationScope, "explicit record scope takes precedence over a packet-only stamp")
}
