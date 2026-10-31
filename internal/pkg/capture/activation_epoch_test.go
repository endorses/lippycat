package capture

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type activationGatedSource struct {
	*mockPcapInterface
	entered, release chan struct{}
}

func (*activationGatedSource) IsOffline() bool { return true }

type activationOfflineSource struct{ *mockPcapInterface }

func (*activationOfflineSource) IsOffline() bool { return true }

func (s *activationGatedSource) SetHandle() error {
	close(s.entered)
	<-s.release
	return s.mockPcapInterface.SetHandle()
}

func TestCaptureActivationEpochPublishedBeforeAnySourcePacket(t *testing.T) {
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	pending := &activationGatedSource{mockPcapInterface: &mockPcapInterface{name: "second", handle: readinessHandle(t)}, entered: make(chan struct{}), release: make(chan struct{})}
	var active atomic.Pointer[string]
	observed := make(chan bool, 2)
	restore := SetPacketObserver(func(info *PacketInfo) {
		epoch := active.Load()
		observed <- epoch != nil && *epoch != "" && *epoch == info.ObservationScope.CaptureEpoch()
	})
	defer restore()
	done := make(chan struct{})
	first := &activationOfflineSource{&mockPcapInterface{name: "first", handle: readinessHandle(t)}}
	var startup error
	go func() {
		defer close(done)
		InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{first, pending}, "udp", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{SourceNodeID: "node", OnCaptureActivation: func(epoch string) error { active.Store(&epoch); return nil }})
	}()
	<-pending.entered
	require.Nil(t, active.Load(), "an incomplete source set cannot publish activation")
	select {
	case <-observed:
		t.Fatal("a source escaped the activation gate")
	default:
	}
	close(pending.release)
	<-done
	require.NoError(t, startup)
	require.Len(t, observed, 2, "both offline sources finish without live-source EOF cancellation")
	require.True(t, <-observed)
	require.True(t, <-observed)
}

func TestCaptureActivationObserverFailurePreventsPackets(t *testing.T) {
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	cause := errors.New("activation refused")
	called := 0
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{&mockPcapInterface{name: "source", handle: readinessHandle(t)}}, "udp", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{SourceNodeID: "node", OnCaptureActivation: func(epoch string) error { called++; require.NotEmpty(t, epoch); return cause }})
	require.ErrorIs(t, startup, cause)
	require.Equal(t, 1, called)
	select {
	case <-buffer.Receive():
		t.Fatal("refused activation published a packet")
	default:
	}
}

func TestCaptureActivationObserverRequiresScopedSources(t *testing.T) {
	source := &observationSource{mockPcapInterface: &mockPcapInterface{name: "source"}}
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	var startup error
	InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{source}, "", buffer, func(_ []layers.LinkType, err error) { startup = err }, CaptureOptions{OnCaptureActivation: func(string) error { t.Fatal("unscoped activation callback invoked"); return nil }})
	require.ErrorContains(t, startup, "requires a source node identity")
	require.False(t, source.opened)
}
