package capture

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func cookedIdentityFrame(index uint32, payload []byte) []byte {
	raw := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(raw[:2], uint16(layers.EthernetTypeIPv6))
	binary.BigEndian.PutUint32(raw[4:8], index)
	binary.BigEndian.PutUint16(raw[8:10], 1)
	return append(raw, payload...)
}

func TestCookedInterfaceIdentitySeparatesPhysicalAndFileNamespaces(t *testing.T) {
	for _, file := range []bool{false, true} {
		facts := observationscope.Facts{NodeID: "node", InterfaceName: "any"}
		if file {
			facts.InterfaceName = ""
			facts.InputFile = "capture.pcapng"
		}
		base, err := observationscope.New(facts)
		require.NoError(t, err)
		for _, index := range []uint32{0, 17, ^uint32(0)} {
			packet := gopacket.NewPacket(cookedIdentityFrame(index, nil), layers.LinkTypeLinuxSLL2, gopacket.Default)
			packet.Metadata().InterfaceIndex = 2
			packet.Metadata().AncillaryData = []any{"backend"}
			scope := originalRecordScope(base, packet)
			physical, known := scope.InterfaceIndex()
			if index != 0 {
				require.True(t, known)
				require.Equal(t, index, physical)
			} else {
				require.Equal(t, !file, known)
				if !file {
					require.EqualValues(t, 2, physical)
				}
			}
			_, known = scope.FileInterfaceID()
			require.False(t, known, "a cooked host index does not establish an IDB namespace")
			if !file {
				stampLiveInterfaceIndex(packet, cookedInterfaceIndex(packet))
			}
			want := uint32(2)
			if !file && index != 0 {
				want = index
			}
			require.Equal(t, want, CaptureInterfaceIndex(packet))
			require.Equal(t, 2, packet.Metadata().InterfaceIndex)
			require.Equal(t, "backend", packet.Metadata().AncillaryData[0])
		}
	}
	for _, raw := range [][]byte{cookedIdentityFrame(17, nil)[:19], append([]byte(nil), cookedIdentityFrame(17, nil)...)} {
		if len(raw) == 20 {
			raw[2] = 1
		}
		packet := gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.Default)
		require.Zero(t, cookedInterfaceIndex(packet), "malformed headers provide no physical fact")
	}
}

func TestCookedInterfaceIdentitySurvivesLiveTransformWithoutScope(t *testing.T) {
	outer, inner := observationVXLANOuterIPv6(t)
	for _, file := range []bool{false, true} {
		for _, scoped := range []bool{false, true} {
			frame := cookedIdentityFrame(^uint32(0), outer)
			path := filepath.Join(t.TempDir(), "cooked.pcap")
			f, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriter(f)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeLinuxSLL2))
			require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(frame), Length: len(frame)}, frame))
			require.NoError(t, f.Close())
			handle, err := pcap.OpenOffline(path)
			require.NoError(t, err)
			t.Cleanup(handle.Close)
			mock := &observationSource{mockPcapInterface: &mockPcapInterface{name: path, handle: handle}}
			var source pcaptypes.PcapInterface = mock
			if file {
				source = &offlineObservationSource{mock}
			}
			options := CaptureOptions{}
			if scoped {
				options.SourceNodeID = "node"
			}
			buffer := NewPacketBuffer(t.Context(), 8)
			var startup error
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, options)
			require.NoError(t, startup)
			buffer.CloseInputs()
			var output []PacketInfo
			for info := range buffer.Receive() {
				output = append(output, info)
			}
			buffer.Close()
			require.Len(t, output, 1)
			require.Equal(t, inner, output[0].Packet.Data())
			require.Equal(t, layers.LinkTypeEthernet, output[0].LinkType)
			require.Zero(t, output[0].Packet.Metadata().InterfaceIndex, "preserve the reader's metadata")
			want := ^uint32(0)
			if file {
				want = 0
			}
			require.Equal(t, want, CaptureInterfaceIndex(output[0].Packet))
			physical, known := output[0].ObservationScope.InterfaceIndex()
			require.Equal(t, scoped, known)
			if scoped {
				require.Equal(t, ^uint32(0), physical)
			}
		}
	}
}
