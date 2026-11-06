//go:build hunter || all

package capture

import (
	"errors"
	"sync/atomic"
	"testing"

	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestInitialCapturePublicationDiscardsBeforeCommitAndReopensAfter(t *testing.T) {
	installer := &compilerHoldInstaller{entered: make(chan struct{}), release: make(chan struct{})}
	oldPath, nextPath := startupCapturePath(t, 1), startupCapturePath(t, 0)
	var opens atomic.Int32
	var published atomic.Bool
	var m *Manager
	m = New(Config{HunterID: "edge", BufferSize: 8, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		if opens.Add(1) == 1 {
			return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{path: oldPath}}}
		}
		require.True(t, published.Load())
		// A replacement provider can expose output without waiting for native
		// startup: initial discard ownership must already have been released.
		m.packetBuffer.Receive()
		return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{path: nextPath}}}
	}}, t.Context())
	t.Cleanup(func() { close(installer.release); m.Stop() })
	require.NoError(t, m.Start(nil))
	<-installer.entered
	oldDone := m.captureDone
	for range 8 {
		require.True(t, m.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "prepolicy"}))
	}
	calls := 0
	require.NoError(t, m.PublishInitialCapturePolicy(preflightBPF("udp"), func() error {
		calls++
		select {
		case <-oldDone:
		default:
			t.Error("initial publication preceded source join")
		}
		require.Zero(t, m.packetBuffer.Snapshot().TotalLength())
		require.EqualValues(t, 1, opens.Load())
		require.Empty(t, m.ActiveCaptureEpoch())
		published.Store(true)
		return nil
	}))
	require.Equal(t, 1, calls)
	require.EqualValues(t, 2, opens.Load())
}

func TestInitialCapturePublicationRejectsClaimedOutputBeforeSourceStop(t *testing.T) {
	m, _, _ := activeCompilerManager(t)
	output := m.packetBuffer.Receive()
	epoch := m.ActiveCaptureEpoch()
	require.True(t, m.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "consumer-owned"}))
	calls := 0
	err := m.PublishInitialCapturePolicy(nil, func() error { calls++; return nil })
	require.ErrorContains(t, err, "already has a consumer")
	require.Zero(t, calls)
	require.True(t, m.CaptureActive())
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	require.Equal(t, "consumer-owned", (<-output).Interface)
}

func TestInitialCapturePublicationInvalidPolicyPreservesRunningSource(t *testing.T) {
	m, _, _ := activeCompilerManager(t)
	epoch := m.ActiveCaptureEpoch()
	require.True(t, m.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "unchanged"}))
	calls := 0
	err := m.PublishInitialCapturePolicy(preflightBPF("udp and SECRET_INVALID ("), func() error { calls++; return nil })
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET_INVALID")
	require.Zero(t, calls)
	require.True(t, m.CaptureActive())
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	require.Equal(t, "unchanged", (<-m.packetBuffer.Receive()).Interface)
}

func TestInitialCapturePublicationRejectsActivatedFiniteSource(t *testing.T) {
	m := New(Config{HunterID: "edge", BufferSize: 8, OfflineFiles: []string{startupCapturePath(t, 0)}}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	<-m.captureDone
	epoch := m.ActiveCaptureEpoch()
	calls := 0
	err := m.PublishInitialCapturePolicy(nil, func() error { calls++; return nil })
	require.ErrorContains(t, err, "finite offline capture")
	require.Zero(t, calls)
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
}

func TestInitialCapturePublicationStagesAndDiscardsUnstartedQueue(t *testing.T) {
	var opens int
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { opens++; return nil }}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.PrepareBuffer())
	require.True(t, m.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "injected-prepolicy"}))
	calls := 0
	require.NoError(t, m.PublishInitialCapturePolicy(nil, func() error {
		calls++
		require.Zero(t, m.packetBuffer.Snapshot().TotalLength())
		return nil
	}))
	require.Equal(t, 1, calls)
	require.Zero(t, opens)
	require.Nil(t, m.captureDone)
	m.packetBuffer.Receive()
}

func TestInitialCapturePublicationCallbackFailureDoesNotOpenSources(t *testing.T) {
	var opens int
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		opens++
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, t.Context())
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start(nil))
	<-m.captureDone
	cause := errors.New("initial application commit refused")
	require.ErrorIs(t, m.PublishInitialCapturePolicy(nil, func() error { return cause }), cause)
	require.Equal(t, 1, opens)
	require.False(t, m.CaptureActive())
	require.Empty(t, m.ActiveCaptureEpoch())
	m.packetBuffer.Receive()
}
