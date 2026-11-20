//go:build hunter || tap || all

package hunter

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestNativeCookedFileSelectorSeparatesPhysicalInterfaceIndices(t *testing.T) {
	for _, secondIndex := range []uint32{3, 4} {
		t.Run(fmt.Sprint(secondIndex), func(t *testing.T) {
			af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewReplay())
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			frame := func(index uint32, payload []byte) []byte {
				// Both cooked records share one file link type. Their physical
				// capture-host interface is supplied independently by each header.
				header := make([]byte, 20)
				binary.BigEndian.PutUint16(header, uint16(layers.EthernetTypeIPv4))
				binary.BigEndian.PutUint32(header[4:], index)
				binary.BigEndian.PutUint16(header[8:], 1)
				header[11] = 6
				copy(header[12:], []byte{0, 1, 2, 3, 4, 5})
				return append(header, selectorTLSPacket(t, payload).Data()...)
			}
			frames := [][]byte{frame(3, selectorClientHello(nil)), frame(secondIndex, []byte(liveDetectorSIP))}
			path := filepath.Join(t.TempDir(), "any.pcap")
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeLinuxSLL2))
			for i, data := range frames {
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100+int64(i), 0), CaptureLength: len(data), Length: len(data)}, data))
			}
			require.NoError(t, file.Close())
			var packets []gopacket.Packet
			require.NoError(t, capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{}, func(_ context.Context, input <-chan capture.PacketInfo) error {
				for info := range input {
					packets = append(packets, info.Packet)
				}
				return nil
			}))
			require.Len(t, packets, 2)
			for i, packet := range packets {
				cooked := packet.Layer(layers.LayerTypeLinuxSLL2).(*layers.LinuxSLL2)
				scope := capture.PacketObservationScope(packet)
				index, known := scope.InterfaceIndex()
				require.True(t, known)
				require.Equal(t, cooked.InterfaceIndex, index)
				require.Equal(t, path, scope.InputFile())
				argument, known := scope.FileArgumentIndex()
				require.True(t, known)
				require.Zero(t, argument)
				require.True(t, time.Unix(100+int64(i), 0).Equal(packet.Metadata().Timestamp))
			}
			require.False(t, af.MatchPacket(packets[0]))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			matched, ids, _ := af.MatchPacketWithSelectionProof(packets[1])
			require.Equal(t, secondIndex != 3, matched)
			if matched {
				require.Equal(t, []string{"alice"}, ids)
			}
		})
	}
}
