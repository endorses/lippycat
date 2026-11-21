//go:build hunter || all

package packetforwarding

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestReliableSendAllowedFinalBoundaryPreservesCustody(t *testing.T) {
	for _, kind := range []string{"data", "loss", "retirement"} {
		t.Run(kind, func(t *testing.T) {
			now := time.Now()
			f := newRawProgressFixture(t, packetspool.DropNew, func() time.Time { return now }, 0)
			counters, err := NewDeliveryCounters(f.spool)
			require.NoError(t, err)
			f.stream.counters = counters
			if kind != "retirement" {
				f.enqueue(t, 1)
			}
			if kind == "loss" {
				f.enqueue(t, 2)
			}
			if kind == "retirement" {
				sealRawFixture(t, f)
			}
			var allowed atomic.Bool
			allowed.Store(kind == "data")
			f.stream.sendAllowed = allowed.Load
			before, observations := counters.SnapshotWithSpool()
			var dataAdmissions atomic.Uint64
			_, done := runRawProgress(t, f, func(ctx context.Context) error {
				dataAdmissions.Add(1)
				// Simulate a delayed cancellation worker after data pacing has
				// admitted work. The actual wire boundary must recheck.
				require.NoError(t, ctx.Err())
				allowed.Store(false)
				return nil
			})
			require.ErrorIs(t, awaitRawProgress(t, done).err, context.Canceled)
			require.Empty(t, f.wire.sent)
			after, observed := counters.SnapshotWithSpool()
			require.Equal(t, before, after, "refusal cannot delete custody, loss coverage or retirement intent")
			require.True(t, proto.Equal(observations, observed), "no actual wire attempt occurred")
			if kind == "data" {
				require.EqualValues(t, 1, dataAdmissions.Load())
			} else {
				require.Zero(t, dataAdmissions.Load())
			}

			// The refusal changed no authority or sequence state. Ordinary
			// signed receipt controls still settle the same retained identity.
			allowed.Store(true)
			cancel, resumed := runRawProgress(t, f, func(context.Context) error {
				if kind == "loss" {
					return context.Canceled
				}
				return nil
			})
			message := f.next(t)
			if kind == "retirement" {
				require.True(t, message.RetireSession)
				require.NoError(t, f.receive(retiredRawReceipt(t, f)))
				require.True(t, f.spool.Status().RetirementConfirmed)
				cancel()
				require.ErrorIs(t, awaitRawProgress(t, resumed).err, context.Canceled)
			} else {
				require.Equal(t, kind == "data", message.Batch != nil)
				require.NoError(t, f.receive(f.receipt(t, message)))
				result := awaitRawProgress(t, resumed)
				if kind == "loss" {
					require.ErrorIs(t, result.err, context.Canceled)
					require.Zero(t, f.spool.Status().PendingLosses)
					require.Equal(t, 1, f.spool.Status().PendingRecords)
				} else {
					require.NoError(t, result.err)
					require.EqualValues(t, 1, result.count)
				}
				cancel()
			}
		})
	}
}

func TestReliableSendAllowedConstructorAndReadiness(t *testing.T) {
	spool := deliverySpool(t, 0)
	wire := &captureSourceClient{}
	stream, err := OpenWithSourceAndCounters(t.Context(), captureSourceConnection{stream: wire}, spool, nil, pipeline.SourceLiveCapture, nil, func() bool { return false })
	require.NoError(t, err)
	t.Cleanup(stream.cancel)
	require.ErrorIs(t, stream.Send(&data.PacketBatch{}), context.Canceled)
	require.Empty(t, wire.messages)
	_, err = OpenWithSourceAndCounters(t.Context(), nil, nil, nil, pipeline.SourceLiveCapture, nil, nil, nil)
	require.ErrorContains(t, err, "at most one")
}
