package captureadapter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestReplayScopeFallbackRetainsKnownFileFacts(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{
		InputFile: "trace.pcapng", FileArgumentIndex: 3, FileArgumentIndexKnown: true,
		FileInterfaceID: 7, FileInterfaceIDKnown: true,
	})
	require.NoError(t, err)
	for _, embedded := range []bool{false, true} {
		info := capture.PacketInfo{Packet: gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)}
		info.Packet.Metadata().Timestamp = time.Unix(1<<40, 123).UTC()
		if embedded {
			capture.StampObservationScope(info.Packet, scope)
		} else {
			info.ObservationScope = scope
			other, err := observationscope.New(observationscope.Facts{InputFile: "other.pcap"})
			require.NoError(t, err)
			capture.StampObservationScope(info.Packet, other)
		}
		envelope := FromPacketInfo(info, pipeline.SourcePCAPReplay)
		require.Equal(t, scope, envelope.Source.ObservationScope)
		require.Equal(t, "trace.pcapng", envelope.Source.InputFile)
		require.EqualValues(t, 3, envelope.Source.ArgumentIndex)
		require.EqualValues(t, 7, envelope.Source.InterfaceIndex)
		require.Equal(t, info.Packet.Metadata().Timestamp, envelope.CaptureTime)
		require.Nil(t, envelope.Source.PacketProvenance, "scope cannot manufacture a physical locator")

		// A path or physical provenance establishes explicit indices, even zero.
		for _, path := range []bool{false, true} {
			explicit := info
			if path {
				explicit.SourcePath = "explicit.pcap"
			} else {
				explicit.Provenance = &offline.PacketProvenance{PhysicalOrdinal: 9}
			}
			ResetFromPacketInfo(envelope, explicit, pipeline.SourcePCAPReplay)
			require.Zero(t, envelope.Source.ArgumentIndex)
			require.Zero(t, envelope.Source.InterfaceIndex)
			require.Same(t, explicit.Provenance, envelope.Source.PacketProvenance)
			if path {
				require.Equal(t, "explicit.pcap", envelope.Source.InputFile)
			} else {
				require.Equal(t, "trace.pcapng", envelope.Source.InputFile)
			}
		}
		live := FromPacketInfo(info)
		require.Empty(t, live.Source.InputFile, "scope projection requires an explicit replay source kind")
		require.Zero(t, live.Source.ArgumentIndex)
	}
}
