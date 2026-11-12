//go:build hunter || all

package capture

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

type generationCleanupCloser func() error

func (close generationCleanupCloser) Close() error { return close() }

func TestOfflineGenerationRetainsFailedCleanupOwnerThroughCompletionAndStop(t *testing.T) {
	manager := New(Config{}, t.Context())
	joined := make(chan struct{})
	generation := &captureGeneration{ctx: t.Context(), done: joined}
	manager.activeGeneration, manager.captureDone = generation, joined
	var attempts atomic.Int32
	cleanupFault := errors.New("temporary cleanup failure")
	result := corecapture.NewOfflineCleanupError(io.ErrUnexpectedEOF, generationCleanupCloser(func() error {
		// Cleanup runs outside the result lock and can inspect its retained owner.
		require.Same(t, generation, manager.Completion().generation)
		if attempts.Add(1) < 3 {
			return cleanupFault
		}
		return nil
	}))
	manager.setGenerationResult(generation, result)
	manager.retryGenerationOfflineCleanup(generation)
	manager.finishGeneration(generation)
	close(joined)
	completion := manager.Completion()
	require.Same(t, result, completion.Wait(t.Context()))
	require.ErrorIs(t, completion.Wait(t.Context()), io.ErrUnexpectedEOF)
	var owner *corecapture.OfflineCleanupError
	require.ErrorAs(t, completion.Wait(t.Context()), &owner)
	require.True(t, owner.Pending())
	require.EqualValues(t, 1, attempts.Load(), "reading completion does not hide or repeatedly execute cleanup")
	manager.Stop()
	require.EqualValues(t, 2, attempts.Load())
	require.True(t, owner.Pending(), "a second failure remains reachable through the same generation result")
	require.Same(t, result, completion.Wait(t.Context()))
	manager.Stop()
	require.EqualValues(t, 3, attempts.Load())
	require.False(t, owner.Pending())
	require.Same(t, result, completion.Wait(t.Context()), "successful cleanup cannot turn a failed source into clean EOF")
	require.ErrorIs(t, completion.Wait(t.Context()), io.ErrUnexpectedEOF)
	manager.Stop()
	require.EqualValues(t, 3, attempts.Load(), "settled owners are not closed again")
}

func TestOfflineStopRetriesCleanupOnlyAfterCaptureRunnerJoins(t *testing.T) {
	manager := New(Config{}, t.Context())
	joined, canceled := make(chan struct{}), make(chan struct{})
	generation := &captureGeneration{ctx: t.Context(), done: joined}
	manager.activeGeneration, manager.captureDone = generation, joined
	manager.captureCancel = func() { close(canceled) }
	var attempts atomic.Int32
	result := corecapture.NewOfflineCleanupError(io.ErrUnexpectedEOF, generationCleanupCloser(func() error {
		attempts.Add(1)
		select {
		case <-joined:
			return nil
		default:
			return errors.New("cleanup raced the capture runner")
		}
	}))
	manager.setGenerationResult(generation, result)
	stopped := make(chan struct{})
	go func() { defer close(stopped); manager.Stop() }()
	<-canceled
	require.Zero(t, attempts.Load())
	select {
	case <-stopped:
		t.Fatal("Stop returned before the capture runner joined")
	default:
	}
	manager.finishGeneration(generation)
	close(joined)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not retry joined cleanup")
	}
	require.EqualValues(t, 1, attempts.Load())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Same(t, result, manager.Completion().Wait(ctx), "published source failure wins a canceled waiter")
}
