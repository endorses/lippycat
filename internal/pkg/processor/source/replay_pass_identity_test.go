package source

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReplayPassIdentitySurvivesThreeJoinedPasses(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{finiteLocalFile(t, false, time.Unix(100, 0))}, OfflinePasses: sourceRepeatCount(3), BatchSize: 1, BatchBuffer: 1})
	require.EqualValues(t, 1, s.CurrentReplayPass())
	require.Empty(t, s.FirstCaptureEpoch())
	require.NoError(t, s.EnableReplayPassBoundaries())
	require.NoError(t, s.SetReplayPassRearm(func(ctx context.Context, next uint32) error {
		require.NoError(t, ctx.Err())
		require.Equal(t, next-1, s.CurrentReplayPass(), "rearm cannot publish a pass before activation")
		return nil
	}))
	_, done := finiteLocalStart(t, s)
	var first string
	seen := map[string]bool{}
	for pass := uint32(1); pass <= 3; pass++ {
		batch := nextRepeatBatch(t, s)
		require.Len(t, batch.Envelopes, 1)
		require.Equal(t, pass, batch.ReplayPass)
		require.Equal(t, pass, s.CurrentReplayPass())
		require.False(t, seen[batch.CaptureEpoch])
		seen[batch.CaptureEpoch] = true
		if pass == 1 {
			first = batch.CaptureEpoch
		}
		require.NotEmpty(t, first)
		require.Equal(t, first, s.FirstCaptureEpoch())
		require.Equal(t, batch.CaptureEpoch, s.CurrentCaptureEpoch())
		batch.RunAfterProcess()
		marker := nextRepeatBatch(t, s)
		require.Equal(t, pass, marker.ReplayPass)
		require.Equal(t, pass, marker.ReplayPassBoundary.Pass)
		require.Equal(t, batch.CaptureEpoch, marker.CaptureEpoch)
		require.Equal(t, pass, s.CurrentReplayPass(), "dequeue does not settle the prior pass")
		require.Equal(t, first, s.FirstCaptureEpoch())
		marker.ReplayPassBoundary.Complete(nil)
	}
	require.NoError(t, finiteLocalResult(t, done))
	require.EqualValues(t, 3, s.Stats().PacketsCaptured)
	require.EqualValues(t, 3, s.Stats().BatchesReceived)
	require.EqualValues(t, 3, s.CurrentReplayPass())
	require.Equal(t, first, s.FirstCaptureEpoch())
}

func TestReplayPassIdentityDoesNotAdvanceOnFailedBoundary(t *testing.T) {
	for _, mode := range []string{"settlement", "cancellation", "activation"} {
		t.Run(mode, func(t *testing.T) {
			path := finiteLocalFile(t, false, time.Unix(100, 0))
			s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, OfflinePasses: sourceRepeatCount(3), BatchSize: 1})
			require.NoError(t, s.EnableReplayPassBoundaries())
			require.NoError(t, s.SetReplayPassRearm(func(context.Context, uint32) error {
				if mode == "activation" {
					return os.Remove(path)
				}
				return nil
			}))
			cancel, done := finiteLocalStart(t, s)
			first := nextRepeatBatch(t, s)
			first.RunAfterProcess()
			marker := nextRepeatBatch(t, s)
			require.EqualValues(t, 1, marker.ReplayPass)
			cause := errors.New("settlement refused")
			if mode == "cancellation" {
				cancel()
			} else if mode == "settlement" {
				marker.ReplayPassBoundary.Complete(cause)
			} else {
				marker.ReplayPassBoundary.Complete(nil)
			}
			err := finiteLocalResult(t, done)
			require.Error(t, err)
			if mode == "settlement" {
				require.ErrorIs(t, err, cause)
			}
			if mode == "cancellation" {
				require.ErrorIs(t, err, context.Canceled)
				marker.ReplayPassBoundary.Complete(nil)
			}
			require.EqualValues(t, 1, s.CurrentReplayPass())
			require.Equal(t, first.CaptureEpoch, s.CurrentCaptureEpoch())
			require.Equal(t, first.CaptureEpoch, s.FirstCaptureEpoch())
			require.EqualValues(t, 1, s.Stats().PacketsCaptured)
			require.Empty(t, finiteLocalCollect(t, s))
		})
	}
}

func TestLiveSourceHasNoReplayPassIdentity(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{})
	t.Cleanup(s.radiusProcessor.Close)
	require.Zero(t, s.CurrentReplayPass())
	require.Empty(t, s.FirstCaptureEpoch())
	require.Empty(t, s.CurrentCaptureEpoch())
}
