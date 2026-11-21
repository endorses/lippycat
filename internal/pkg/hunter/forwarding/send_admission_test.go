//go:build hunter || all

package forwarding

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestSendAllowedRefusesReadyWorkWithoutTransportCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var allowed atomic.Bool
		allowed.Store(true)
		var checks atomic.Uint64
		manager, stream, stats, cleanup := newDeliveryManager(t, Config{DeferAdmission: true, SendAllowed: func() bool {
			checks.Add(1)
			close(entered)
			<-release
			return allowed.Load()
		}}, 2)
		defer cleanup()
		manager.batchQueue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
		manager.batchQueue <- &pipeline.PacketBatch{Sequence: 2, Packets: []*pipeline.PacketEnvelope{packet()}}
		manager.ReleaseAdmission()
		<-entered
		allowed.Store(false) // the absolute boundary is observed by the predicate
		require.NoError(t, stream.ctx.Err(), "timer/cancellation worker has not run")
		close(release)
		manager.Wait()
		require.EqualValues(t, 1, checks.Load())
		require.Empty(t, stream.sequences)
		require.EqualValues(t, 2, stats.retirement.Load())
		require.Zero(t, stats.dropped.Load(), "no RPC error occurred")
		require.Len(t, manager.batchQueue, 1, "unowned successor queue remains intact")
		require.ErrorIs(t, manager.WaitDelivery(context.Background()), ErrDeliveryIncomplete)
	})
}

func TestSendAllowedPreservesAlreadyAdmittedSendOwnership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var allowed atomic.Bool
		allowed.Store(true)
		manager, stream, stats, cleanup := newDeliveryManager(t, Config{DeferAdmission: true, SendAllowed: allowed.Load}, 2)
		defer cleanup()
		stream.entered, stream.release = make(chan struct{}, 1), make(chan struct{})
		manager.batchQueue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
		manager.batchQueue <- &pipeline.PacketBatch{Sequence: 2, Packets: []*pipeline.PacketEnvelope{packet(), packet(), packet()}}
		manager.ReleaseAdmission()
		<-stream.entered
		allowed.Store(false)
		delivery := awaitDelivery(manager, context.Background())
		requireDeliveryPending(t, delivery)
		require.Zero(t, stats.retirement.Load())
		close(stream.release)
		manager.Wait()
		require.ErrorIs(t, <-delivery, ErrDeliveryIncomplete)
		require.Equal(t, []uint64{1}, stream.sequences)
		require.EqualValues(t, 2, stats.forwarded.Load())
		require.EqualValues(t, 3, stats.retirement.Load())
		require.Zero(t, stats.dropped.Load())
	})
}

func TestSendAllowedReliableWaitRefusesWithoutCallingHandoff(t *testing.T) {
	var attempts atomic.Uint64
	result := make(chan error, 1)
	manager, _, _, cleanup := newDeliveryManager(t, Config{SendAllowed: func() bool { return false }, DurableSendNext: func(ctx context.Context, _ data.DataService_StreamPacketsClient, wait func(context.Context) error) (uint64, error) {
		err := wait(ctx)
		if err == nil {
			attempts.Add(1)
		}
		result <- err
		return 0, err
	}}, 1)
	defer cleanup()
	require.ErrorIs(t, <-result, context.Canceled)
	manager.Wait()
	require.Zero(t, attempts.Load())
}
