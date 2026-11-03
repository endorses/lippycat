//go:build processor || tap || all

package processor

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func processorFinitePCAP(t *testing.T, corrupt bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i := 0; i < 3; i++ {
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
			&layers.Ethernet{SrcMAC: []byte{0, 0, 0, 0, 0, 1}, DstMAC: []byte{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4},
			&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}},
			&layers.UDP{SrcPort: 40000, DstPort: 55000}, gopacket.Payload([]byte{byte(i)})))
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(int64(100-i), 123), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}, buffer.Bytes()))
	}
	if corrupt {
		for _, value := range []uint32{101, 0, 10, 10} {
			require.NoError(t, binary.Write(file, binary.LittleEndian, value))
		}
		_, err = file.Write([]byte{0, 1})
		require.NoError(t, err)
	}
	require.NoError(t, file.Close())
	return path
}
func processorFiniteOutput(t *testing.T, path string) []byte {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	var result []byte
	for {
		raw, _, err := reader.ReadPacketData()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		packet := gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default)
		udp, ok := packet.TransportLayer().(*layers.UDP)
		require.True(t, ok)
		require.Len(t, udp.Payload, 1)
		result = append(result, udp.Payload[0])
	}
	return result
}
func TestProcessorFiniteOfflineSourceDrainsFinalPartialBatchAndReturns(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean EOF", true: "accepted prefix before later corruption"}[corrupt], func(t *testing.T) {
			input := processorFinitePCAP(t, corrupt)
			output := filepath.Join(t.TempDir(), "output.pcap")
			p, err := newTestProcessor(t, Config{ProcessorID: "tap-finite", ListenAddr: "127.0.0.1:0", WriteFile: output})
			require.NoError(t, err)
			local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{input}, BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1, ProcessorID: "tap-finite"})
			p.SetPacketSource(local)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- p.Start(ctx) }()
			select {
			case err := <-done:
				if corrupt {
					require.ErrorIs(t, err, io.ErrUnexpectedEOF)
					require.NotErrorIs(t, err, context.Canceled)
				} else {
					require.NoError(t, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("processor did not drain and join finite source completion")
			}
			require.NoError(t, ctx.Err(), "normal finite completion needs no caller cancellation")
			require.EqualValues(t, 3, p.GetStats().TotalPacketsReceived, "all accepted envelopes reach the actual processor")
			require.EqualValues(t, 3, local.Stats().PacketsCaptured)
			require.Zero(t, local.Stats().PacketsDropped)
			require.Equal(t, []byte{0, 1, 2}, processorFiniteOutput(t, output), "shutdown drains the last partial batch through actual PCAP output")
			select {
			case _, open := <-local.Batches():
				require.False(t, open)
			default:
				t.Fatal("finite source left its batch channel open")
			}
		})
	}
}
