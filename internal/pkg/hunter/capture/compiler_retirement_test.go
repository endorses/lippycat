//go:build hunter || all

package capture

import (
	"sync"
	"sync/atomic"
	"testing"

	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestCompilerRetirementWaitsForNativeAndAttachmentCleanup(t *testing.T) {
	attachment := &runtimeResultAttachment{closeEntered: make(chan struct{}), closeRelease: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(attachment.closeRelease) }) }
	m := New(Config{HunterID: "edge", BufferSize: 8, FilterInstaller: runtimeResultInstaller{prepare: func() sharedcapture.PreparedFilter { return attachment }}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&runtimeResultLiveInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}}
	}}, t.Context())
	t.Cleanup(func() { release(); m.Stop() })
	var lease *sharedcapture.CaptureCompilerLease
	m.captureOptions.OnCaptureCompilerReady = func(l *sharedcapture.CaptureCompilerLease) error { lease = l; return nil }
	require.NoError(t, m.Start(nil))
	<-attachment.closeEntered
	require.False(t, lease.AllSourcesJoined(), "native close alone must not claim completed source cleanup")
	require.True(t, lease.AllSourcesRetiring())
	validated := make(chan error, 1)
	go func() { validated <- m.ValidateCaptureFilters(preflightBPF("udp")) }()
	select {
	case err := <-validated:
		t.Fatalf("validation finished before source cleanup: %v", err)
	default:
	}
	release()
	require.NoError(t, <-validated)
	<-m.captureDone
	require.True(t, lease.AllSourcesJoined())
}

func TestRestartAfterPhysicalRetirementJoinsGenerationBeforeOpening(t *testing.T) {
	var opens atomic.Int32
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		opens.Add(1)
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, t.Context())
	var lease *sharedcapture.CaptureCompilerLease
	m.captureOptions.OnCaptureCompilerReady = func(l *sharedcapture.CaptureCompilerLease) error {
		if opens.Load() == 1 {
			lease = l
		}
		return nil
	}
	require.NoError(t, m.Start(nil))
	<-m.captureDone
	require.True(t, lease.AllSourcesJoined())
	// Recreate the legitimate interval after all physical source workers retire
	// but before manager bookkeeping and its completion channel finish joining.
	pendingDone := make(chan struct{})
	var joinOnce sync.Once
	finishJoin := func() { joinOnce.Do(func() { close(pendingDone) }) }
	cancelled := make(chan struct{})
	m.lifecycleMu.Lock()
	m.resultMu.Lock()
	m.activeGeneration.finished = false
	m.activeGeneration.compiler = lease
	m.resultMu.Unlock()
	oldCancel := m.captureCancel
	m.captureDone = pendingDone
	m.captureCancel = func() { oldCancel(); close(cancelled) }
	m.lifecycleMu.Unlock()
	t.Cleanup(func() { finishJoin(); m.Stop() })
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("udp")), "physically retired compiler must use ordinary preflight while bookkeeping joins")
	result := make(chan error, 1)
	go func() { result <- m.Restart(nil) }()
	<-cancelled
	require.EqualValues(t, 1, opens.Load(), "replacement must still wait for full generation completion")
	finishJoin()
	require.NoError(t, <-result)
	require.EqualValues(t, 2, opens.Load())
}
