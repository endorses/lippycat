//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestObservedBoundaryCountsRefusedCallsOnly(t *testing.T) {
	for _, state := range []string{"closed", "wrong generation", "missing generation", "expired authority", "admitted false", "admitted true", "initialization error", "other entrypoint"} {
		t.Run(state, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := hunterstats.New()
			deadline := time.Now().Add(time.Hour)
			m := New(Config{DeferAdmission: true, RequireCaptureProvenance: true, CaptureAllowed: func(now time.Time) bool { return now.Before(deadline) }}, collector, nil, ctx, nil)
			t.Cleanup(func() { cancel(); m.Wait(); m.initErr = nil; require.NoError(t, m.Close()) })
			generation := m.captureGeneration
			want := uint64(3)
			var mutations int
			switch state {
			case "closed":
				require.NoError(t, m.Close())
			case "wrong generation":
				generation++
			case "missing generation":
				generation = 0
			case "expired authority":
				deadline = time.Unix(1, 0)
			case "initialization error":
				m.initErr = errors.New("setup failed")
				want = 0
			case "admitted false", "admitted true", "other entrypoint":
				want = 0
			}
			for range 3 {
				if state == "other entrypoint" {
					_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{})
					require.ErrorIs(t, err, ErrCaptureProvenance)
					continue
				}
				got := m.WithObservedCaptureBoundary(generation, func() bool { mutations++; return state == "admitted true" })
				require.Equal(t, state == "admitted true", got)
			}
			if state == "admitted false" || state == "admitted true" {
				require.Equal(t, 3, mutations)
			} else {
				require.Zero(t, mutations)
			}
			heartbeat := collector.ToProto(0)
			require.NotNil(t, heartbeat.ObservedCaptureBoundaryRefusedAttempts)
			require.Equal(t, want, heartbeat.GetObservedCaptureBoundaryRefusedAttempts())
			legacy := want
			if state == "other entrypoint" {
				legacy = 3
			}
			require.Equal(t, legacy, heartbeat.BatchChannelDrops)
			require.Equal(t, legacy, heartbeat.PacketsDropped)
			require.Zero(t, heartbeat.GetRetirementDiscards())
			require.Zero(t, heartbeat.GetCaptureQueueRetiredPacketProducts())
			require.Zero(t, heartbeat.GetSendErrorPacketProducts())
			require.Zero(t, heartbeat.GetSelectionRevalidationRejectedPacketProducts())
			require.Zero(t, heartbeat.GetBatchQueueRefusedPacketProducts())
		})
	}
}

func TestObservedBoundarySharedRunReplacementAndImmutableBatch(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	queue := make(chan *pipeline.PacketBatch, 3)
	old := New(Config{DeferAdmission: true}, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); old.Wait(); require.NoError(t, old.Close()) })
	old.AddPacketToBatch(packet())
	old.SendBatch()
	first := <-queue
	defer releasePayloads(first.Packets)
	require.True(t, first.Stats.ObservedCaptureBoundaryRefusedAttemptsKnown)
	require.Zero(t, first.Stats.ObservedCaptureBoundaryRefusedAttempts)
	require.NoError(t, old.Close())
	for range 2 {
		require.False(t, old.WithObservedCaptureBoundary(0, func() bool { t.Error("retired mutation"); return true }))
	}
	heartbeat := collector.ToProto(0)
	require.EqualValues(t, 2, heartbeat.GetObservedCaptureBoundaryRefusedAttempts())
	require.Zero(t, first.Stats.ObservedCaptureBoundaryRefusedAttempts)

	nextCtx, cancelNext := context.WithCancel(t.Context())
	next := New(Config{DeferAdmission: true}, collector, nil, nextCtx, queue)
	t.Cleanup(func() { cancelNext(); next.Wait(); require.NoError(t, next.Close()) })
	require.False(t, next.WithObservedCaptureBoundary(0, func() bool { return false }))
	next.AddPacketToBatch(packet())
	next.SendBatch()
	second := <-queue
	defer releasePayloads(second.Packets)
	require.True(t, second.Stats.ObservedCaptureBoundaryRefusedAttemptsKnown)
	require.Equal(t, heartbeat.GetObservedCaptureBoundaryRefusedAttempts(), second.Stats.ObservedCaptureBoundaryRefusedAttempts)
	require.Equal(t, heartbeat.CounterEpoch, second.Stats.CounterEpoch)
	require.Equal(t, heartbeat.BatchChannelDrops, second.Stats.BatchChannelDrops)
	require.Equal(t, heartbeat.PacketsDropped, second.Stats.Dropped)
	require.EqualValues(t, 2, collector.GetObservedCaptureBoundaryRefusedAttempts())
}

func TestObservedBoundarySaturationDoesNotAlterAdmission(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	collector.RecordObservedCaptureBoundaryRefusedAttempts(math.MaxUint64 - 1)
	m := New(Config{DeferAdmission: true, RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }}, collector, nil, ctx, nil)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	for n := 0; n < 2; n++ {
		require.False(t, m.WithObservedCaptureBoundary(0, func() bool { t.Error("invalid mutation"); return true }))
		s := collector.ToProto(0)
		require.Equal(t, uint64(math.MaxUint64), s.GetObservedCaptureBoundaryRefusedAttempts())
		require.Equal(t, uint64(math.MaxUint64), s.BatchChannelDrops)
		require.Equal(t, n == 1, s.GetCountersSaturated())
	}
	mutations := 0
	require.True(t, m.WithObservedCaptureBoundary(m.captureGeneration, func() bool { mutations++; return true }))
	require.False(t, m.WithObservedCaptureBoundary(m.captureGeneration, func() bool { mutations++; return false }))
	require.Equal(t, 2, mutations, "diagnostic overflow must not gate admitted callbacks")
	require.Equal(t, uint64(math.MaxUint64), collector.GetObservedCaptureBoundaryRefusedAttempts())
}

type legacyObservedSnapshotCollector struct{ flowStats }

func (s *legacyObservedSnapshotCollector) CounterSnapshot() counterutil.Snapshot {
	return counterutil.Snapshot{Epoch: "legacy-source", PostCaptureDropped: s.dropped.Load(), Dropped: s.dropped.Load()}
}

func TestObservedBoundaryLegacyCollectorUnknownAvailability(t *testing.T) {
	for _, collector := range []StatsCollector{&flowStats{}, &legacyObservedSnapshotCollector{}} {
		ctx, cancel := context.WithCancel(t.Context())
		queue := make(chan *pipeline.PacketBatch, 1)
		m := New(Config{DeferAdmission: true, RequireCaptureProvenance: true}, collector, nil, ctx, queue)
		t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
		require.False(t, m.WithObservedCaptureBoundary(0, func() bool { t.Error("invalid mutation"); return true }))
		require.EqualValues(t, 1, collector.GetDropped())
		// Remove provenance requirements only to publish this collector's legacy
		// observation; lack of the new capability must still mean unavailable.
		m.config.RequireCaptureProvenance = false
		m.AddPacketToBatch(packet())
		m.SendBatch()
		batch := <-queue
		require.False(t, batch.Stats.ObservedCaptureBoundaryRefusedAttemptsKnown)
		require.Zero(t, batch.Stats.ObservedCaptureBoundaryRefusedAttempts)
	}
}
