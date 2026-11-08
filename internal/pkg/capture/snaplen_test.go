package capture

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type snaplenCaptureInterface struct {
	*mockPcapInterface
	configured         int
	configurationError error
	opened             bool
	activationSnaplen  int
}

func (i *snaplenCaptureInterface) ConfigureSnaplen(n int) error {
	i.configured = n
	return i.configurationError
}
func (i *snaplenCaptureInterface) SetHandle() error {
	i.activationSnaplen = i.configured
	i.opened = true
	return i.mockPcapInterface.SetHandle()
}

func TestCaptureSnaplenConfiguredBeforeActivation(t *testing.T) {
	h := readinessHandle(t)
	requested := h.SnapLen()
	source := &snaplenCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "configured", handle: h}}
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Snaplen: requested})
	require.NoError(t, startup)
	require.True(t, source.opened)
	require.Equal(t, requested, source.configured)
	require.Equal(t, requested, source.activationSnaplen)
}

func TestCaptureSnaplenRejectsUnsupportedAndMismatchedSources(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(map[bool]string{false: "unsupported", true: "mismatch"}[mismatch], func(t *testing.T) {
			h := readinessHandle(t)
			var source pcaptypes.PcapInterface = &mockPcapInterface{name: "source", handle: h}
			if mismatch {
				source = &snaplenCaptureInterface{mockPcapInterface: source.(*mockPcapInterface)}
			}
			buffer := NewPacketBuffer(t.Context(), 8)
			defer buffer.Close()
			var startup error
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Snaplen: 96})
			require.ErrorContains(t, startup, "snaplen")
			select {
			case packet := <-buffer.Receive():
				t.Fatalf("packet escaped failed snaplen setup: %v", packet)
			default:
			}
			if mismatch {
				var detail *pcaptypes.SnaplenMismatchError
				require.ErrorAs(t, startup, &detail)
				require.Equal(t, 96, detail.Requested)
				require.Positive(t, detail.Effective)
				_, _, err := h.ReadPacketData()
				require.ErrorIs(t, err, io.EOF)
			}
		})
	}
}

func TestCaptureSnaplenRejectionPreservesCauseAndDoesNotOpen(t *testing.T) {
	cause := errors.New("SECRET backend configuration")
	source := &snaplenCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "source"}, configurationError: cause}
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Snaplen: 96})
	require.ErrorIs(t, startup, cause)
	require.NotContains(t, startup.Error(), "SECRET")
	require.False(t, source.opened)
}

func TestCaptureSnaplenPreservesTruncationMetadata(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "truncated.pcap"))
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(96, layers.LinkTypeEthernet))
	raw := make([]byte, 96)
	copy(raw, createTestPacket().Packet.Data())
	want := gopacket.CaptureInfo{Timestamp: time.Unix(1234, 567000), CaptureLength: 96, Length: 8192}
	require.NoError(t, writer.WritePacket(want, raw))
	require.NoError(t, file.Close())
	handle, err := pcap.OpenOffline(file.Name())
	require.NoError(t, err)
	source := &snaplenCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "truncated", handle: handle}}
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Snaplen: 96})
	require.NoError(t, startup)
	select {
	case packet := <-buffer.Receive():
		require.Equal(t, raw, packet.Packet.Data())
		actual := packet.Packet.Metadata().CaptureInfo
		actual.AncillaryData = nil // Local immutable ownership is separate from physical capture facts.
		require.Equal(t, want, actual)
		require.Equal(t, want, packet.OriginalRecord().CaptureInfo())
	case <-time.After(time.Second):
		t.Fatal("truncated packet was not captured")
	}
}

func TestCaptureSnaplenInvalidOptionDoesNotOpenSources(t *testing.T) {
	for _, value := range []int{-1, pcaptypes.MaxPcapSnapshotLen + 1} {
		source := &snaplenCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "source"}}
		buffer := NewPacketBuffer(t.Context(), 8)
		var startup error
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{Snaplen: value})
		require.ErrorContains(t, startup, "snaplen")
		require.False(t, source.opened)
		buffer.Close()
	}
}
