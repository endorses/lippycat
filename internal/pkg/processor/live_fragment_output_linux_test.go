//go:build all && linux

package processor

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestLiveFragmentUnifiedWriterFailureJoinsSource(t *testing.T) {
	eth := &layers.Ethernet{SrcMAC: []byte{0, 0, 0, 0, 0, 1}, DstMAC: []byte{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 42, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, Flags: layers.IPv4MoreFragments}
	var frames [][]byte
	for _, part := range [][]byte{{0x9c, 0x40, 0x13, 0xc4, 0, 16, 0, 0}, []byte("payload!")} {
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, gopacket.Payload(part)))
		frames = append(frames, buf.Bytes())
		ip.Flags, ip.FragOffset = 0, 1
	}
	p, err := newTestProcessor(t, Config{ProcessorID: "fragment-io", ListenAddr: "127.0.0.1:0", WriteFile: "/dev/full"})
	require.NoError(t, err)
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	closeWrite := sync.OnceValue(writer.Close)
	t.Cleanup(func() {
		require.NoError(t, closeWrite())
		if err := reader.Close(); err != nil && !errors.Is(err, os.ErrClosed) && !errors.Is(err, syscall.EBADF) {
			t.Errorf("close transferred capture reader: %v", err)
		}
	})
	input := pcapgo.NewWriter(writer)
	require.NoError(t, input.WriteFileHeader(65535, layers.LinkTypeEthernet))
	// Publish both completed datagrams in the same batch before the failed
	// write. The unopened suffix must release its forwarding reservation too.
	for range 2 {
		for _, frame := range frames {
			require.NoError(t, input.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(frame), Length: len(frame)}, frame))
		}
	}
	// Keep the generated input open through the real live capture handoff.
	// Closing on processor cancellation makes the blocked third read join.
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "fragment-io", ProtocolMode: "voip", BatchSize: 2, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 2, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		context.AfterFunc(p.ctx, func() { closeWrite() })
		return []pcaptypes.PcapInterface{&gatedLearnedInterface{open: func() (*pcap.Handle, error) { return pcap.OpenOfflineFile(reader) }}}
	}})
	p.SetPacketSource(local)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = p.Start(ctx)
	require.ErrorContains(t, err, "live tap original PCAP processing")
	require.ErrorIs(t, err, syscall.ENOSPC)
	require.NoError(t, ctx.Err())
	require.EqualValues(t, 4, local.Stats().PacketsCaptured)
	require.EqualValues(t, 2, local.Stats().PacketsForwarded)
	require.Zero(t, local.ForwardingPayloadSnapshot().Bytes)
}
