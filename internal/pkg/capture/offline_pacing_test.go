package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

type fakeOfflinePacingTimer struct {
	channel chan time.Time
	stopped atomic.Bool
}

func (t *fakeOfflinePacingTimer) Channel() <-chan time.Time { return t.channel }
func (t *fakeOfflinePacingTimer) Stop() bool                { return !t.stopped.Swap(true) }

type offlinePacingRequest struct {
	delay time.Duration
	timer *fakeOfflinePacingTimer
}

func offlinePacingHarness(t *testing.T) (context.Context, context.CancelFunc, <-chan offlinePacingRequest) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	requests := make(chan offlinePacingRequest, 16)
	factory := func(d time.Duration) offlinePacingTimer {
		timer := &fakeOfflinePacingTimer{channel: make(chan time.Time, 1)}
		requests <- offlinePacingRequest{d, timer}
		return timer
	}
	return context.WithValue(ctx, offlinePacingTimerKey{}, factory), cancel, requests
}
func pacingReceive[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatalf("test synchronization failed: %v", ctx.Err())
		var zero T
		return zero
	}
}
func pacingRecord(at time.Time, missing bool) PacketInfo {
	return PacketInfo{ObservationTime: at, ObservationTimeKnown: true, Provenance: &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: missing}}}
}
func TestOfflinePacerDefaultSyntheticAndWideTimestampSemantics(t *testing.T) {
	ctx, cancel, requests := offlinePacingHarness(t)
	disabled := newOfflinePacer(ctx, false)
	disabled.accepted(pacingRecord(time.Time{}, false))
	require.NoError(t, disabled.wait(ctx, pacingRecord(time.Unix(100, 0).UTC(), false)))
	require.Empty(t, requests, "unpaced default creates no timers")
	p := newOfflinePacer(ctx, true)
	p.accepted(pacingRecord(time.Time{}, true))
	require.False(t, p.known)
	first := time.Unix(100, 0).UTC()
	require.NoError(t, p.wait(ctx, pacingRecord(first, false)))
	p.accepted(pacingRecord(first, false))
	require.True(t, p.known)
	require.NoError(t, p.wait(ctx, pacingRecord(first, true)))
	require.Empty(t, requests)
	explicitZero := newOfflinePacer(ctx, true)
	explicitZero.accepted(pacingRecord(time.Time{}, false))
	require.True(t, explicitZero.known)
	done := make(chan error, 1)
	go func() {
		done <- explicitZero.wait(ctx, pacingRecord(time.Date(3000, 1, 1, 0, 0, 0, 0, time.UTC), false))
	}()
	request := pacingReceive(t, ctx, requests)
	require.Equal(t, time.Duration(math.MaxInt64), request.delay)
	request.timer.channel <- time.Now() // value is deliberately unrelated wall time
	second := pacingReceive(t, ctx, requests)
	require.Equal(t, time.Duration(math.MaxInt64), second.delay)
	require.True(t, request.timer.stopped.Load())
	cancel()
	require.ErrorIs(t, pacingReceive(t, context.Background(), done), context.Canceled)
	require.True(t, second.timer.stopped.Load())
}
func TestOfflinePacedSourceOrderBackpressureAndClockOwnership(t *testing.T) {
	ctx, _, requests := offlinePacingHarness(t)
	base := time.Unix(100, 0).UTC()
	first := writeTimestampedTestPCAP(t, []time.Time{base, base.Add(3 * time.Second), base.Add(time.Second)})
	second := writeTimestampedTestPCAP(t, []time.Time{base.Add(8 * time.Second)})
	records := make(chan PacketInfo, 4)
	release := make(chan struct{})
	done := make(chan error, 1)
	clock := observationclock.NewReplay()
	go func() {
		done <- RunOfflineSourceOrderStream(ctx, []string{first, second}, "", CaptureOptions{OfflinePace: true}, func(_ context.Context, packets <-chan PacketInfo) error {
			for packet := range packets {
				clock.Advance(packet.ObservationTime)
				records <- packet
				if packet.SourceIndex == 0 && packet.SourceSequence == 0 {
					select {
					case <-release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
			}
			return nil
		})
	}()
	gotFirst := pacingReceive(t, ctx, records)
	require.Equal(t, base, gotFirst.ObservationTime)
	gap := pacingReceive(t, ctx, requests)
	require.Equal(t, 3*time.Second, gap.delay)
	require.Equal(t, base, clock.Now(), "a pending paced record cannot advance the owned replay clock")
	gap.timer.channel <- time.Unix(-1000000, 0) // backward wall-clock values do not alter scheduling
	require.Equal(t, base, clock.Now(), "downstream stall is independent of replay time even after pacing finishes")
	close(release)
	gotSecond := pacingReceive(t, ctx, records)
	require.Equal(t, base.Add(3*time.Second), gotSecond.ObservationTime)
	gotThird := pacingReceive(t, ctx, records)
	require.Equal(t, gotSecond.ObservationTime, gotThird.ObservationTime)
	gap = pacingReceive(t, ctx, requests)
	require.Equal(t, 5*time.Second, gap.delay)
	require.Equal(t, base.Add(3*time.Second), clock.Now())
	gap.timer.channel <- time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	gotLast := pacingReceive(t, ctx, records)
	require.Equal(t, uint32(1), gotLast.SourceIndex)
	require.Equal(t, base.Add(8*time.Second), clock.Now())
	require.NoError(t, pacingReceive(t, ctx, done))
	require.Empty(t, requests)
}
func TestOfflinePacedSourceCancellationKeepsAcceptedFinalHighWater(t *testing.T) {
	ctx, cancel, requests := offlinePacingHarness(t)
	base := time.Unix(100, 0).UTC()
	path := writeTimestampedTestPCAP(t, []time.Time{base, base.Add(time.Hour)})
	records := make(chan PacketInfo, 2)
	done := make(chan error, 1)
	var final time.Time
	var known bool
	var fault atomic.Bool
	go func() {
		done <- RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{OfflinePace: true, OnRuntimeError: func(error) { fault.Store(true) }, OnOfflineObservationComplete: func(at time.Time, seen bool) { final, known = at, seen }}, func(_ context.Context, packets <-chan PacketInfo) error {
			for packet := range packets {
				records <- packet
			}
			return nil
		})
	}()
	pacingReceive(t, ctx, records)
	request := pacingReceive(t, ctx, requests)
	require.Equal(t, time.Hour, request.delay)
	cancel()
	require.ErrorIs(t, pacingReceive(t, context.Background(), done), context.Canceled)
	require.Empty(t, records)
	require.Equal(t, base, final)
	require.True(t, known)
	require.False(t, fault.Load())
	require.True(t, request.timer.stopped.Load())
}
func TestOfflinePacedSourceMissingTimestampDoesNotAnchorZero(t *testing.T) {
	ctx, _, requests := offlinePacingHarness(t)
	path := syntheticTimeFixture(t, binary.LittleEndian, []uint32{3, 6, 3, 6}, []uint64{0, 100, 0, 102}, 0)
	records := make(chan PacketInfo, 4)
	done := make(chan error, 1)
	go func() {
		done <- RunOfflineSourceOrderStream(ctx, []string{path}, "", CaptureOptions{OfflinePace: true}, func(_ context.Context, packets <-chan PacketInfo) error {
			for packet := range packets {
				records <- packet
			}
			return nil
		})
	}()
	require.True(t, pacingReceive(t, ctx, records).ObservationTime.IsZero())
	require.Equal(t, time.Unix(100, 0).UTC(), pacingReceive(t, ctx, records).ObservationTime)
	require.Equal(t, time.Unix(100, 0).UTC(), pacingReceive(t, ctx, records).ObservationTime)
	request := pacingReceive(t, ctx, requests)
	require.Equal(t, 2*time.Second, request.delay)
	request.timer.channel <- time.Now()
	require.Equal(t, time.Unix(102, 0).UTC(), pacingReceive(t, ctx, records).ObservationTime)
	require.NoError(t, pacingReceive(t, ctx, done))
}
func TestOfflineRealPacingTimerCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p := newOfflinePacer(ctx, true)
	p.accepted(pacingRecord(time.Unix(1, 0), false))
	cancel()
	require.True(t, errors.Is(p.wait(ctx, pacingRecord(time.Unix(2, 0), false)), context.Canceled))
}

func TestOfflinePacedSourceFilteredProgressAndEOFTail(t *testing.T) {
	ctx, _, requests := offlinePacingHarness(t)
	base := time.Unix(100, 0).UTC()
	path := writeTimestampedTestPCAPWithPayload(t, []timestampedPayload{
		{timestamp: base, payload: "keep"}, {timestamp: base.Add(10 * time.Second), payload: "drop"},
		{timestamp: base.Add(5 * time.Second), payload: "keep"}, {timestamp: base.Add(15 * time.Second), payload: "drop"},
	})
	records := make(chan PacketInfo, 2)
	done := make(chan error, 1)
	var final time.Time
	var seen bool
	var count atomic.Int64
	go func() {
		done <- RunOfflineSourceOrderStream(ctx, []string{path}, "udp[8] = 107", CaptureOptions{OfflinePace: true, OnOriginalRecord: func() { count.Add(1) }, OnOfflineObservationComplete: func(at time.Time, known bool) { final, seen = at, known }}, func(_ context.Context, packets <-chan PacketInfo) error {
			for packet := range packets {
				records <- packet
			}
			return nil
		})
	}()
	require.Equal(t, base, pacingReceive(t, ctx, records).ObservationTime)
	gap := pacingReceive(t, ctx, requests)
	require.Equal(t, 10*time.Second, gap.delay)
	gap.timer.channel <- time.Now()
	second := pacingReceive(t, ctx, records)
	require.Equal(t, base.Add(10*time.Second), second.ObservationTime)
	require.Equal(t, base.Add(5*time.Second), second.Packet.Metadata().Timestamp)
	require.NoError(t, pacingReceive(t, ctx, done))
	require.True(t, seen)
	require.Equal(t, base.Add(15*time.Second), final)
	require.EqualValues(t, 4, count.Load())
	require.Empty(t, requests)
}
