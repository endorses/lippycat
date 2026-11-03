package source

import (
	"context"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func assertDetectorRefusalBeforeLocalCapture(t *testing.T, want string) {
	t.Helper()
	called := false
	s := NewLocalSource(LocalSourceConfig{CaptureInterfaces: func() []pcaptypes.PcapInterface { called = true; return nil }})
	before := detector.GetDefaultIfInitialized()
	err := s.Start(t.Context())
	require.ErrorContains(t, err, want)
	require.False(t, called, "no backend discovery or open may occur on invalid limits")
	require.False(t, s.started)
	require.True(t, s.stopped, "failed initial startup must retire the source owner")
	require.ErrorIs(t, s.ctx.Err(), context.Canceled)
	select {
	case _, open := <-s.Batches():
		require.False(t, open, "failed owner closes Batches for its consumer")
	default:
		t.Fatal("failed startup left Batches open")
	}
	require.ErrorContains(t, s.Start(t.Context()), "local capture source is closed")
	require.Nil(t, s.packetBuffer.Load(), "capture buffers must not be allocated")
	require.Zero(t, s.Stats().PacketsCaptured)
	require.Same(t, before, detector.GetDefaultIfInitialized(), "validation must not initialize detector state")
}

func TestLocalSourceDetectorRefusalPrecedesCapture(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for name, value := range map[string]any{"unlimited": 0, "malformed": "SECRET-invalid"} {
		t.Run(name, func(t *testing.T) {
			viper.Reset()
			viper.Set("detector.max_flows", value)
			assertDetectorRefusalBeforeLocalCapture(t, "detector.max_flows")
		})
	}
}

func TestLocalSourceDetectorSharedMismatchPrecedesCapture(t *testing.T) {
	const marker = "LIPPYCAT_TEST_LOCAL_DETECTOR_OWNER"
	if os.Getenv(marker) != "child" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLocalSourceDetectorSharedMismatchPrecedesCapture$")
		command.Env = append(os.Environ(), marker+"=child")
		output, err := command.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	viper.Reset()
	for _, env := range []string{"LIPPYCAT_DETECTOR_MAX_FLOWS", "LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS"} {
		require.NoError(t, os.Unsetenv(env))
	}
	d, err := detector.InitDefaultWithConfig(detector.Limits{MaxFlows: 11, MaxCacheEntries: 13, MaxSIPIPPairs: 17})
	require.NoError(t, err)
	defer d.Shutdown()
	assertDetectorRefusalBeforeLocalCapture(t, "differ")
}

func TestLocalSourceDuplicateActiveStartDoesNotRevalidateOrRetireOwner(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	path := terminalCapturePCAP(t, false)
	entered := make(chan struct{})
	s := NewLocalSource(LocalSourceConfig{BufferSize: 8, BatchBuffer: 1, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		close(entered)
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}})
	cancel, done := startOriginalRecordSource(t, s)
	waitTerminalCapture(t, entered)
	waitTerminalCapture(t, s.captureDone)
	viper.Set("detector.max_flows", 0)
	viper.Set("processor.detection_workers", 99)
	require.NoError(t, s.Start(t.Context()), "duplicate active Start does not acquire ownership or revalidate a running owner")
	require.NoError(t, s.ctx.Err())
	select {
	case _, open := <-s.Batches():
		require.True(t, open, "duplicate Start must not close the running owner's channel")
	default:
	}
	finishOriginalRecordSource(t, cancel, done)
}

func TestLocalSourceOwnsWorkerCountBeforeCaptureOpen(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("processor.detection_workers", 3)
	path := terminalCapturePCAP(t, false)
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	s := NewLocalSource(LocalSourceConfig{CaptureInterfaces: func() []pcaptypes.PcapInterface {
		close(entered)
		<-release
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}})
	cancel, done := startOriginalRecordSource(t, s)
	waitTerminalCapture(t, entered)
	// The source cannot have opened the backend or started batching yet. This
	// handoff proves worker resolution occurred before capture setup, not later
	// in a scheduler-dependent batching goroutine.
	require.Equal(t, 3, s.detectionWorkers)
	viper.Set("processor.detection_workers", 7)
	viper.Set("detector.max_flows", 0)
	unblock()
	waitTerminalCapture(t, s.captureDone)
	require.NoError(t, s.Start(t.Context()), "duplicate ownership does not reread mutated startup configuration")
	require.Equal(t, 3, s.detectionWorkers)
	finishOriginalRecordSource(t, cancel, done)
}

func TestLocalSourcePolicyRestartReusesOwnedWorkerCount(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("processor.detection_workers", 2)
	path := terminalCapturePCAP(t, false)
	s := NewLocalSource(LocalSourceConfig{CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}})
	cancel, done := startOriginalRecordSource(t, s)
	// The initial reader's EOF is the configuration mutation barrier. The
	// source and its batch worker remain live for the real policy replacement.
	require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.captureDone != nil }, 5*time.Second, time.Millisecond)
	waitTerminalCapture(t, s.captureDone)
	consumed := make(chan struct{})
	go func() {
		defer close(consumed)
		for batch := range s.Batches() {
			batch.RunAfterProcess()
		}
	}()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	require.NoError(t, s.ApplyPolicyBoundary(ctx, "udp", func() error {
		viper.Set("processor.detection_workers", 9)
		viper.Set("detector.max_flows", 0)
		return nil
	}))
	require.Equal(t, 2, s.detectionWorkers)
	waitTerminalCapture(t, s.captureDone)
	require.NoError(t, s.Start(t.Context()), "duplicate Start must not revalidate after replacement")
	finishOriginalRecordSource(t, cancel, done)
	waitTerminalCapture(t, consumed)
}

func TestFiniteLocalSourceOwnsSingleIngressWorker(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	viper.Set("processor.detection_workers", 16)
	path := finiteLocalFile(t, false, time.Unix(1, 0))
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}})
	_, done := finiteLocalStart(t, s)
	finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	require.Equal(t, 1, s.detectionWorkers)
}
