//go:build processor || tap || all

package processor

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCaptureScopeSettlementRejectsRunningFinalizerWithoutWaiting(t *testing.T) {
	r := NewCallLifecycleRegistry(CallLifecycleConfig{})
	key := scopedCallKey("replay/one", "call")
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	r.SubscribeFinalizer(func(event CallFinalizationEvent) error {
		// Reentering from the callback must fail explicitly rather than wait
		// for this same callback to return.
		err := r.RequireCaptureScopeFinalizersJoined("replay/one")
		if !errors.Is(err, ErrCaptureScopeUnsettled) {
			return errors.New("callback incorrectly observed a settled scope")
		}
		close(entered)
		<-release
		return nil
	})
	var result CallFinalizationResult
	go func() { defer close(done); result = r.Finalize(key, CallFinalizationManual) }()
	t.Cleanup(func() { unblock.Do(func() { close(release) }); <-done })
	<-entered
	require.ErrorIs(t, r.RequireCaptureScopeFinalizersJoined("replay/one"), ErrCaptureScopeUnsettled)
	require.NoError(t, r.RequireCaptureScopeFinalizersJoined("live"))
	require.NoError(t, r.RequireCaptureScopeFinalizersJoined("replay/two"))
	unblock.Do(func() { close(release) })
	<-done
	require.NoError(t, result.Err)
	require.NoError(t, r.RequireCaptureScopeFinalizersJoined("replay/one"))
}

func TestCaptureScopeSettlementPreservesRequiredFinalizerFailure(t *testing.T) {
	r := NewCallLifecycleRegistry(CallLifecycleConfig{})
	failure := errors.New("required close failed")
	r.SubscribeFinalizer(func(CallFinalizationEvent) error { return failure })
	require.ErrorIs(t, r.Finalize(scopedCallKey("replay/one", "call"), CallFinalizationCaptureEnd).Err, failure)
	require.ErrorIs(t, r.RequireCaptureScopeFinalizersJoined("replay/one"), failure)
	require.ErrorIs(t, r.RequireCaptureScopeFinalizersJoined("live"), failure, "a terminal resource failure remains globally fail-closed")
}

func TestSessionCaptureScopeRejectsDetachedWriterCallback(t *testing.T) {
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir = true, t.TempDir()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	reentrant := make(chan error, 1)
	var unblock sync.Once
	var session *SessionOutputManager
	cfg.OnFileClose = func(string) {
		reentrant <- session.FinishCaptureScope("replay/one")
		close(entered)
		<-release
	}
	writer, err := NewPcapWriterManager(cfg)
	require.NoError(t, err)
	monitor := NewCallCompletionMonitorWithLifecycle(DefaultCallCompletionMonitorConfig(), voip.NewCallAggregator(), writer, writer.lifecycle)
	session = newSessionOutputManager(writer, monitor)
	key := scopedCallKey("replay/one", "same")
	require.NoError(t, session.WritePacket(key, "a", "b", time.Unix(100, 0), []byte{1, 2}, layers.LinkTypeEthernet, false))
	var finalErr error
	go func() { defer close(done); _, finalErr = writer.FinalizeCall(key, CallFinalizationManual) }()
	t.Cleanup(func() { unblock.Do(func() { close(release) }); <-done; require.NoError(t, session.Close()) })
	<-entered
	require.ErrorIs(t, <-reentrant, ErrCaptureScopeUnsettled)
	writer.mu.RLock()
	_, exists := writer.writers[key]
	writer.mu.RUnlock()
	require.False(t, exists, "writer already detached before its callback completes")
	require.ErrorIs(t, session.FinishCaptureScope("replay/one"), ErrCaptureScopeUnsettled)
	require.NoError(t, session.FinishCaptureScope("replay/two"), "a blocked sibling callback must not cause a global wait")
	unblock.Do(func() { close(release) })
	<-done
	require.NoError(t, finalErr)
	require.NoError(t, session.FinishCaptureScope("replay/one"))
}

func TestSessionCaptureScopeRetainsEarlierWriterCloseFailure(t *testing.T) {
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir = true, t.TempDir()
	writer, err := NewPcapWriterManager(cfg)
	require.NoError(t, err)
	session := newSessionOutputManager(writer, nil)
	t.Cleanup(func() { require.NoError(t, session.Close()) })
	key := scopedCallKey("replay/one", "call")
	require.NoError(t, session.WritePacket(key, "a", "b", time.Unix(100, 0), []byte{1, 2}, layers.LinkTypeEthernet, false))
	require.NoError(t, writer.writers[key].sipFile.Close())
	_, failure := writer.FinalizeCall(key, CallFinalizationManual)
	require.Error(t, failure)
	require.ErrorIs(t, writer.FinalizationError(), failure)
	require.ErrorIs(t, session.FinishCaptureScope("replay/one"), failure)
}
