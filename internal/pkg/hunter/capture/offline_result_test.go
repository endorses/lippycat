//go:build hunter || all

package capture

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestOfflineManagerInvalidConfigurationBeforeBuffer(t *testing.T) {
	path := startupCapturePath(t, 0)
	many := make([]string, corecapture.DefaultOfflineMaxFiles+1)
	for i := range many {
		many[i] = path
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{"missing identity", func(c *Config) { c.HunterID = "" }},
		{"invalid identity", func(c *Config) { c.HunterID = strings.Repeat("x", 4097) }},
		{"explicit live", func(c *Config) { c.Interfaces = []string{"any"} }},
		{"interface provider", func(c *Config) { c.CaptureInterfaces = func() []pcaptypes.PcapInterface { return nil } }},
		{"empty path", func(c *Config) { c.OfflineFiles = []string{""} }},
		{"missing path", func(c *Config) { c.OfflineFiles = []string{path + ".missing"} }},
		{"directory", func(c *Config) { c.OfflineFiles = []string{t.TempDir()} }},
		{"source limit", func(c *Config) { c.OfflineFiles = many }},
		{"snaplen", func(c *Config) { c.Snaplen = 65535 }},
		{"kernel buffer", func(c *Config) { value := 0; c.KernelBufferBytes = &value }},
		{"promiscuous", func(c *Config) { value := false; c.Promiscuous = &value }},
		{"installer", func(c *Config) { c.FilterInstaller = runtimeResultInstaller{} }},
		{"IPv4", func(c *Config) { c.IPv4Defrag.StaleAge = -time.Second }},
		{"IPv6", func(c *Config) { c.IPv6Defrag.StaleAge = -time.Second }},
		{"ESP", func(c *Config) { c.ESPConfig = &corecapture.OfflineESPConfig{ICVSize: 7} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{HunterID: "offline-test", OfflineFiles: []string{path}, BufferSize: 1}
			tc.edit(&cfg)
			manager := New(cfg, t.Context())
			require.Error(t, manager.PrepareBuffer())
			require.Error(t, manager.Start(nil))
			require.Nil(t, manager.GetPacketBuffer())
			require.Nil(t, manager.Completion())
			require.Empty(t, manager.ActiveCaptureEpoch())
		})
	}
}

func TestOfflineManagerCompletionRetainsEOFAndClonedPaths(t *testing.T) {
	paths := []string{startupCapturePath(t, 0)}
	manager := New(Config{HunterID: "offline-test", OfflineFiles: paths, BufferSize: 1}, t.Context())
	paths[0] += ".caller-mutated"
	t.Cleanup(manager.Stop)
	require.Nil(t, manager.Completion())
	require.NoError(t, manager.Start(nil))
	completion := manager.Completion()
	require.NotNil(t, completion)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, completion.Wait(ctx))
	require.NotEmpty(t, manager.ActiveCaptureEpoch())
	require.True(t, manager.OwnsCaptureEpoch(manager.ActiveCaptureEpoch()))
	alreadyCanceled, stop := context.WithCancel(t.Context())
	stop()
	for range 100 {
		require.NoError(t, completion.Wait(alreadyCanceled), "published source result wins a concurrent canceled waiter")
	}
	require.ErrorContains(t, manager.Start(nil), "cannot be started again")
	require.Same(t, completion.generation, manager.Completion().generation)
}

func TestOfflineManagerCanceledWaitDoesNotStopSource(t *testing.T) {
	path := startupCapturePath(t, 5000)
	observed := make(chan struct{})
	var records atomic.Uint64
	var faults atomic.Uint64
	manager := New(Config{HunterID: "offline-test", OfflineFiles: []string{path}, BufferSize: 1, SIPBufferSize: 1,
		OnOriginalRecord: func() {
			if records.Add(1) == 2 {
				close(observed)
			}
		}, OnTerminalError: func(error) { faults.Add(1) },
	}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	completion := manager.Completion()
	waitRuntimeResult(t, observed, "source did not read its prefix")
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, completion.Wait(canceled), context.Canceled)
	require.True(t, manager.CaptureActive(), "canceling a waiter must not cancel the source")
	stop, done := context.WithTimeout(t.Context(), 5*time.Second)
	defer done()
	require.NoError(t, manager.Quiesce(stop))
	require.ErrorIs(t, completion.Wait(stop), context.Canceled, "source cancellation remains distinct from clean EOF")
	require.Zero(t, faults.Load())
	require.Less(t, records.Load(), uint64(5000), "blocked admission must stop without scanning the rest of the file")
}

func TestOfflineManagerFinalFaultMatchesPublishedCause(t *testing.T) {
	var faults atomic.Uint64
	published := make(chan error, 1)
	manager := New(Config{HunterID: "offline-test", OfflineFiles: []string{malformedRuntimeCapture(t)}, BufferSize: 1,
		OnTerminalError: func(err error) { faults.Add(1); published <- err },
	}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	completion := manager.Completion()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	final := completion.Wait(ctx)
	require.ErrorIs(t, final, io.ErrUnexpectedEOF)
	select {
	case early := <-published:
		require.ErrorIs(t, early, io.ErrUnexpectedEOF)
	case <-ctx.Done():
		t.Fatal("fault was not published")
	}
	require.EqualValues(t, 1, faults.Load())
	require.NotEmpty(t, manager.ActiveCaptureEpoch())
	canceled, stop := context.WithCancel(t.Context())
	stop()
	require.ErrorIs(t, completion.Wait(canceled), io.ErrUnexpectedEOF)
	require.False(t, errors.Is(final, context.Canceled))
}

func TestCompletionSnapshotRemainsBoundToJoinedGeneration(t *testing.T) {
	path := startupCapturePath(t, 0)
	manager := New(Config{HunterID: "snapshot-test", BufferSize: 1, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: path}}
	}}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	first := manager.Completion()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, first.Wait(ctx))
	require.NoError(t, manager.Restart(nil))
	second := manager.Completion()
	require.NotSame(t, first.generation, second.generation)
	require.NoError(t, second.Wait(ctx))
	require.NoError(t, first.Wait(ctx), "a completed handle must not start waiting on its replacement")
}
