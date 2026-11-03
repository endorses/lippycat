package source

import (
	"context"
	"os"
	"os/exec"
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
	require.NoError(t, s.Start(t.Context()), "duplicate active Start does not acquire ownership or revalidate a running owner")
	require.NoError(t, s.ctx.Err())
	select {
	case _, open := <-s.Batches():
		require.True(t, open, "duplicate Start must not close the running owner's channel")
	default:
	}
	finishOriginalRecordSource(t, cancel, done)
}
