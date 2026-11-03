package capture

import (
	"context"
	"io"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOriginalRecordCountsFragmentsBeforeReconstruction(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		var records atomic.Uint64
		frames := udpFragmentFrames(t, ipv6, 5060, []byte("INVITE sip:a@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
		output := runFragmentCapture(t, frames, layers.LinkTypeRaw, CaptureOptions{ReassembleIPFragments: true, OnOriginalRecord: func() { records.Add(1) }})
		require.Equal(t, uint64(len(frames)), records.Load())
		require.Len(t, output, 1, "reconstructed output is not an additional source record")
	}
}

func TestOriginalRecordCountsBeforeQueueAdmission(t *testing.T) {
	source := runtimeFileSource(t, false, true)
	buffer := NewPacketBuffer(context.Background(), 1)
	buffer.Close()
	var records atomic.Uint64
	require.NoError(t, InitWithBufferReadyChecked(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { require.NoError(t, err) }, CaptureOptions{OnOriginalRecord: func() { records.Add(1) }}))
	require.Equal(t, uint64(1), records.Load(), "queue refusal cannot erase original capture")
}

func TestOriginalRecordReadBoundaryIncludesCanceledSuccessOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	packet := gopacket.NewPacket([]byte{1}, gopacket.LayerTypePayload, gopacket.Default)
	var records atomic.Uint64
	reader := originalRecordReader{reader: scriptedPacketReader{read: func() (gopacket.Packet, error) { cancel(); return packet, nil }}, observed: func() { records.Add(1) }}
	got, err := nextCapturePacket(ctx, reader, "fixture", true)
	require.NoError(t, err)
	require.Nil(t, got)
	require.Equal(t, uint64(1), records.Load(), "success is owned even when cancellation discards delivery")
	for _, result := range []struct {
		packet gopacket.Packet
		err    error
	}{{nil, nil}, {nil, io.EOF}, {nil, syscall.EAGAIN}, {packet, io.ErrUnexpectedEOF}} {
		reader.reader = scriptedPacketReader{read: func() (gopacket.Packet, error) { return result.packet, result.err }}
		_, _ = reader.NextPacket()
	}
	require.Equal(t, uint64(1), records.Load(), "failed, empty, and transient reads aren't captures")
}
