package mediaadmission

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDiagnosticCountersActualBoundaries(t *testing.T) {
	for _, name := range []string{"attributed", "rejected", "alerts", "dropped"} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(100, 0)
			d := NewDiagnostics(1, time.Second)
			owner := OwnerID{Session: 1, Generation: 1}
			d.Selection(owner, 7, true, true, now)
			var act func()
			var count func(MediaDiagnostics) uint64
			switch name {
			case "attributed":
				d.attributed = math.MaxUint64 - 1
				act = func() { d.Attributed(owner) }
				count = func(s MediaDiagnostics) uint64 { return s.AttributedPackets }
			case "rejected":
				d.rejected = math.MaxUint64 - 1
				act = func() { d.Selection(OwnerID{Session: 2}, 7, true, true, now) }
				count = func(s MediaDiagnostics) uint64 { return s.TrackingRejected }
			case "alerts":
				d.alerts = math.MaxUint64 - 1
				act = func() { now = now.Add(2 * time.Second); require.Len(t, d.MissingAlerts(now), 1) }
				count = func(s MediaDiagnostics) uint64 { return s.Alerts }
			case "dropped":
				d.publishedDropped.Store(math.MaxUint64 - 1)
				act = func() { d.mu.Lock(); d.Attributed(owner); d.mu.Unlock() }
				count = func(s MediaDiagnostics) uint64 { return s.AttributionDropped }
			}
			epoch := d.Snapshot(now).CounterEpoch
			require.NotEmpty(t, epoch)
			act()
			s := d.Snapshot(now)
			require.Equal(t, uint64(math.MaxUint64), count(s))
			require.False(t, s.CountersSaturated)
			act()
			s = d.Snapshot(now)
			require.Equal(t, uint64(math.MaxUint64), count(s))
			require.True(t, s.CountersSaturated)
			require.Equal(t, 1, s.Tracked)
			require.Equal(t, uint64(1), d.nextReference)
			d.Finalized(owner)
			s = d.Snapshot(now)
			require.Zero(t, s.Tracked)
			require.Equal(t, epoch, s.CounterEpoch)
			require.True(t, s.CountersSaturated)
		})
	}
}

func TestDiagnosticCountersSaturationDoesNotFreezeFreshness(t *testing.T) {
	now := time.Unix(100, 0)
	d := NewDiagnostics(1, time.Second)
	owner := OwnerID{Session: 1, Generation: 1}
	d.Selection(owner, 3, true, true, now)
	reference := d.calls[owner].reference
	d.publishedDropped.Store(math.MaxUint64)
	for i := uint64(1); i <= 3; i++ {
		d.AttributionUnavailable()
		require.Equal(t, i, d.attributionDropped.Load())
		require.Empty(t, d.MissingAlerts(now.Add(time.Hour)))
		s := d.Snapshot(now.Add(time.Hour))
		require.Equal(t, 1, s.ObservationUncertain)
		require.Zero(t, s.SelectedAnsweredWithoutMedia)
		require.True(t, s.CountersSaturated)
		d.Attributed(owner)
		require.Zero(t, d.Snapshot(now).ObservationUncertain)
	}
	d.Expectation(owner, 3, true, true, 2, now)
	alerts := d.MissingAlerts(now.Add(2 * time.Second))
	require.Equal(t, []MissingMediaAlert{{Reference: reference, Domain: 3}}, alerts)
	require.Equal(t, uint64(2), d.calls[owner].revision)
	require.Equal(t, uint64(math.MaxUint64), d.Snapshot(now).AttributionDropped)
}

func TestDiagnosticCountersPassiveLifetimeAndConcurrentPressure(t *testing.T) {
	require.Empty(t, (*Diagnostics)(nil).Snapshot(time.Time{}).CounterEpoch)
	require.Empty(t, (&Diagnostics{}).Snapshot(time.Time{}).CounterEpoch)
	d := NewDiagnostics(1, time.Second)
	require.NotEqual(t, d.Snapshot(time.Time{}).CounterEpoch, NewDiagnostics(1, time.Second).Snapshot(time.Time{}).CounterEpoch)
	require.False(t, d.Snapshot(time.Time{}).CountersSaturated)
	d.publishedDropped.Store(math.MaxUint64 - 1)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				d.AttributionUnavailable()
			}
		})
	}
	for range 100 {
		s := d.Snapshot(time.Time{})
		require.GreaterOrEqual(t, s.AttributionDropped, uint64(math.MaxUint64-1))
	}
	wg.Wait()
	s := d.Snapshot(time.Time{})
	require.Equal(t, uint64(math.MaxUint64), s.AttributionDropped)
	require.True(t, s.CountersSaturated)
	require.Equal(t, uint64(400), d.attributionDropped.Load())
}
