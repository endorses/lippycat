package capture

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type readTimeoutCaptureInterface struct {
	*typedCaptureInterface
	requests, atOpen []int
	failure          error
}

func (s *readTimeoutCaptureInterface) ConfigureReadTimeout(ms int) error {
	s.requests = append(s.requests, ms)
	return s.failure
}
func (s *readTimeoutCaptureInterface) SetHandle() error {
	s.atOpen = append([]int(nil), s.requests...)
	return s.typedCaptureInterface.SetHandle()
}

func TestCaptureReadTimeoutBeforeActivationAndFileApplicability(t *testing.T) {
	for _, offline := range []bool{false, true} {
		ms := 350
		source := &readTimeoutCaptureInterface{typedCaptureInterface: &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "timeout-source", handle: readinessHandle(t)}, offline: offline}}
		source.onOpen = func() { ms = 900 }
		options := CaptureOptions{ReadTimeoutMS: &ms}
		clone := options.Clone()
		require.NotSame(t, options.ReadTimeoutMS, clone.ReadTimeoutMS)
		buffer := NewPacketBuffer(t.Context(), 8)
		var startup error
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, options)
		require.NoError(t, startup)
		if offline {
			require.Empty(t, source.requests)
		} else {
			require.Equal(t, []int{350}, source.atOpen)
		}
		require.Equal(t, 350, *clone.ReadTimeoutMS)
		buffer.Close()
	}
}
func TestCaptureReadTimeoutRejectsBeforeOpeningSource(t *testing.T) {
	for _, kind := range []string{"invalid", "unsupported", "backend rejection"} {
		t.Run(kind, func(t *testing.T) {
			ms := 350
			source := &readTimeoutCaptureInterface{typedCaptureInterface: &typedCaptureInterface{mockPcapInterface: &mockPcapInterface{name: "timeout-source"}}}
			var iface pcaptypes.PcapInterface = source
			if kind == "invalid" {
				ms = -1
			}
			if kind == "unsupported" {
				iface = source.typedCaptureInterface
			}
			cause := errors.New("PRIVATE backend rejection")
			if kind == "backend rejection" {
				source.failure = cause
			}
			buffer := NewPacketBuffer(t.Context(), 8)
			defer buffer.Close()
			var startup error
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{iface}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{ReadTimeoutMS: &ms})
			require.ErrorContains(t, startup, "read timeout")
			require.NotContains(t, startup.Error(), "PRIVATE")
			require.False(t, source.opened)
			if kind == "backend rejection" {
				require.ErrorIs(t, startup, cause)
			}
		})
	}
}
