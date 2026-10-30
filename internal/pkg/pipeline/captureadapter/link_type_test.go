package captureadapter

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestWideCaptureLinkTypeSurvivesLocalAndWireAdapters(t *testing.T) {
	for _, code := range []uint32{256, 276, 65535, 65536, math.MaxUint32} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			raw := []byte{0x45, 1, 2, 3}
			originalBytes := append([]byte(nil), raw...)
			packet := gopacket.NewPacket(raw, layers.LinkType(code), gopacket.NoCopy)
			ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123456789), CaptureLength: len(raw), Length: 64, InterfaceIndex: 17, AncillaryData: []any{"borrowed"}}
			packet.Metadata().CaptureInfo = ci
			info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkType(code), Interface: "input.pcapng", SourcePath: "/capture/input.pcapng", SourceIndex: 2, SourceSequence: 41, SourceInterfaceID: 17}

			envelope := FromPacketInfo(info, pipeline.SourcePCAPReplay)
			require.Equal(t, layers.LinkType(code), envelope.LinkType)
			require.Same(t, packet, envelope.Packet())
			local := ToPacketInfo(envelope)
			require.Equal(t, info, local, "local adapters must preserve the original capture record")

			wire, err := grpcadapter.ToCapturedPacket(envelope)
			require.NoError(t, err)
			require.Equal(t, code, wire.LinkType)
			encoded, err := proto.Marshal(wire)
			require.NoError(t, err)
			decodedWire := &data.CapturedPacket{}
			require.NoError(t, proto.Unmarshal(encoded, decodedWire))
			restored, err := grpcadapter.FromCapturedPacket(decodedWire, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay})
			require.NoError(t, err)
			out := ToPacketInfo(restored)
			require.Equal(t, code, uint32(out.LinkType))
			require.Equal(t, info.Interface, out.Interface)
			require.Equal(t, info.SourceInterfaceID, out.SourceInterfaceID)
			require.Equal(t, raw, out.Packet.Data())
			require.True(t, ci.Timestamp.Equal(out.Packet.Metadata().Timestamp))
			require.Equal(t, ci.CaptureLength, out.Packet.Metadata().CaptureLength)
			require.Equal(t, ci.Length, out.Packet.Metadata().Length)
			require.Equal(t, ci.InterfaceIndex, out.Packet.Metadata().InterfaceIndex)
			require.Nil(t, out.Packet.LinkLayer(), "an unknown code must not wrap to a known frame decoder")
			require.Nil(t, out.Packet.NetworkLayer())
			require.NotNil(t, out.Packet.ErrorLayer())
			require.Contains(t, out.Packet.ErrorLayer().Error().Error(), fmt.Sprint(code))
			require.Equal(t, originalBytes, raw)
			require.Equal(t, ci, packet.Metadata().CaptureInfo, "borrowed capture metadata must remain unchanged")

			// Wire buffers are detached from the borrowed packet and from the
			// restored envelope, even when the link code cannot be decoded.
			wire.Data[0] = 0xff
			decodedWire.Data[1] = 0xff
			require.Equal(t, originalBytes, packet.Data())
			require.Equal(t, originalBytes, out.Packet.Data())
		})
	}
}
