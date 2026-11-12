package source

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

type sourceCleanupCloser struct {
	file     *os.File
	fail     int64
	attempts atomic.Int64
	before   func()
}

func (c *sourceCleanupCloser) Close() error {
	if c.before != nil {
		c.before()
	}
	if c.attempts.Add(1) <= c.fail {
		return errors.New("attachment close still unavailable")
	}
	return c.file.Close()
}

func sourceCleanupOwner(t *testing.T, fail int64) (*sourceCleanupCloser, error, *capture.OfflineCleanupError) {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "owned-attachment"))
	require.NoError(t, err)
	t.Cleanup(func() {
		if _, err := file.Stat(); err == nil {
			require.NoError(t, file.Close())
		}
	})
	closer := &sourceCleanupCloser{file: file, fail: fail}
	cause := errors.New("initial attachment close failed")
	failure := capture.NewOfflineCleanupError(cause, closer)
	var owner *capture.OfflineCleanupError
	require.ErrorAs(t, failure, &owner)
	return closer, cause, owner
}

func TestOfflineCleanupOwnerSurvivesInitialRunnerFailureAndStopRetry(t *testing.T) {
	closer, cause, owner := sourceCleanupOwner(t, 2)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "missing.pcap")}})
	s.recordOfflineError(owner)
	result := s.Start(t.Context())
	require.ErrorIs(t, result, os.ErrNotExist)
	require.ErrorIs(t, result, cause)
	require.EqualValues(t, 2, closer.attempts.Load(), "joined runner and final source join each retry the retained attachment")
	require.True(t, owner.Pending())
	_, err := closer.file.Stat()
	require.NoError(t, err, "failed retries retain their actual descriptor")
	var returned *capture.OfflineCleanupError
	require.ErrorAs(t, result, &returned)
	require.Same(t, owner, returned)
	s.Stop()
	require.False(t, owner.Pending())
	require.EqualValues(t, 3, closer.attempts.Load())
	_, err = closer.file.Stat()
	require.ErrorIs(t, err, os.ErrClosed)
	require.ErrorIs(t, result, cause, "successful release cannot turn the terminal source result into success")
	require.ErrorIs(t, s.offlineFailure(), cause)
	s.Stop()
	require.EqualValues(t, 3, closer.attempts.Load(), "successful cleanup remains idempotent")
}

func TestOfflineCleanupAfterNativeJoinRetainsAcceptedPrefixAndOriginalFault(t *testing.T) {
	closer, cause, owner := sourceCleanupOwner(t, 1)
	path := finiteLocalFile(t, false, time.Unix(1, 0))
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 100})
	terminal := errors.New("native EOF failed")
	var nativeJoined atomic.Bool
	closer.before = func() { require.True(t, nativeJoined.Load(), "cleanup must follow native finisher return") }
	s.SetTCPAssembler(&offlineOwnerFinisher{finish: func(context.Context) error {
		nativeJoined.Store(true)
		return errors.Join(terminal, owner)
	}})
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	result := finiteLocalResult(t, done)
	require.ErrorIs(t, result, terminal)
	require.ErrorIs(t, result, cause)
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Envelopes, 1, "accepted prefix must drain despite cleanup failure")
	require.EqualValues(t, 1, closer.attempts.Load())
	require.True(t, owner.Pending())
	var workers sync.WaitGroup
	for range 4 {
		workers.Add(1)
		go func() { defer workers.Done(); s.Stop() }()
	}
	workers.Wait()
	require.EqualValues(t, 2, closer.attempts.Load(), "concurrent Stop retries close the attachment exactly once")
	require.False(t, owner.Pending())
	require.ErrorIs(t, s.offlineFailure(), terminal)
	require.ErrorIs(t, s.offlineFailure(), cause)
}

func TestOfflineStopRetriesOnlyAfterCaptureRunnerJoins(t *testing.T) {
	closer, _, owner := sourceCleanupOwner(t, 0)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"unused"}})
	defer s.radiusProcessor.Close()
	s.captureDone = make(chan struct{})
	s.recordOfflineError(owner)
	attempted := make(chan struct{})
	closer.before = func() { close(attempted) }
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.stopped }, time.Second, time.Millisecond)
	select {
	case <-attempted:
		t.Fatal("cleanup raced the still-owned capture runner")
	default:
	}
	select {
	case <-stopped:
		t.Fatal("Stop returned before capture owner joined")
	default:
	}
	close(s.captureDone)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop did not finish after capture join")
	}
	require.False(t, owner.Pending())
	require.EqualValues(t, 1, closer.attempts.Load())
}
