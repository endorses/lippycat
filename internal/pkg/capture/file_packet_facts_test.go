package capture

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestNativeFileDisplayRetainsExactPhysicalFacts(t *testing.T) {
	for _, missing := range []bool{false, true} {
		physicalTime := time.Unix(100, 7).UTC()
		if missing {
			physicalTime = time.Time{}
		}
		raw := []byte{1, 2, 3}
		effective := gopacket.CaptureInfo{Timestamp: time.Unix(200, 9).UTC(), CaptureLength: len(raw), Length: 99}
		physical := effective
		physical.Timestamp = physicalTime
		packet := gopacket.NewPacket(raw, layers.LinkTypeNull, gopacket.Default)
		packet.Metadata().CaptureInfo = effective
		provenance := &offline.PacketProvenance{SourcePath: "capture.pcapng", SourceIndex: 3, PhysicalOrdinal: 7, LogicalSequence: 5,
			Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian,
				SectionID: 2, InterfaceID: 4, LinkType: 0, Snaplen: 65535, TimestampMissing: missing,
				TimestampResolutionBase: 2, TimestampResolutionExponent: 10, TimestampOffset: -4},
			OriginalCapture: physical, EffectiveCapture: effective}
		display := ConvertPacketToDisplay(PacketInfo{Packet: packet, Provenance: provenance, LinkType: layers.LinkTypeNull})
		require.NotNil(t, display.FileFacts)
		require.Equal(t, types.FilePacketOriginal, display.FileFacts.Representation)
		require.Equal(t, provenance.SourcePath, display.FileFacts.SourcePath)
		require.Equal(t, provenance.SourceIndex, display.FileFacts.SourceIndex)
		require.Equal(t, provenance.PhysicalOrdinal, display.FileFacts.PhysicalOrdinal)
		require.Equal(t, provenance.LogicalSequence, display.FileFacts.LogicalSequence)
		require.Equal(t, physical, display.FileFacts.OriginalCapture)
		require.Equal(t, effective, display.FileFacts.EffectiveCapture)
		require.Equal(t, missing, display.FileFacts.Context.TimestampMissing)
		require.Equal(t, uint32(2), display.FileFacts.Context.SectionID)
		require.Equal(t, int64(-4), display.FileFacts.Context.TimestampOffset)
		require.Empty(t, display.FileFacts.CaptureEpoch)
		require.Empty(t, display.CaptureCallKey)
		ci, data, err := pcap.PacketDisplayToGopacket(display)
		if missing {
			require.ErrorContains(t, err, "missing physical timestamp")
		} else {
			require.NoError(t, err)
			require.Equal(t, physical, ci)
			require.Equal(t, raw, data)
		}
	}
}

func TestFileDisplayJSONRetainsOwnedRecipeWithoutChangingLegacyShape(t *testing.T) {
	recipe := packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}}
	provenance := offline.PacketProvenance{SourcePath: "input.pcap", ViewRecipe: &recipe}
	facts := FilePacketFacts(&provenance, true)
	recipe.Steps[0].Kind = packetview.ESPNULL
	encoded, err := json.Marshal(types.PacketDisplay{FileFacts: facts})
	require.NoError(t, err)
	var decoded types.PacketDisplay
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	require.Equal(t, packetview.VXLAN, decoded.FileFacts.ViewRecipe.Steps[0].Kind)
	legacy, err := json.Marshal(types.PacketDisplay{})
	require.NoError(t, err)
	require.NotContains(t, string(legacy), "FileFacts")
}
