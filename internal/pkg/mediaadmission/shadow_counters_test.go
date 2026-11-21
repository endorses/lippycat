package mediaadmission

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestShadowCountersActualNineBoundaries(t *testing.T) {
	for _, tt := range []struct {
		name  string
		field func(*ShadowStats) *uint64
		step  uint64
	}{
		{"preselection", func(s *ShadowStats) *uint64 { return &s.Preselection }, 1},
		{"publication", func(s *ShadowStats) *uint64 { return &s.PublicationWindow }, 1},
		{"rejection", func(s *ShadowStats) *uint64 { return &s.RejectedAfterPublication }, 1},
		{"admitted", func(s *ShadowStats) *uint64 { return &s.Admitted }, 1},
		{"incomplete", func(s *ShadowStats) *uint64 { return &s.Incomplete }, 1},
		{"ambiguous", func(s *ShadowStats) *uint64 { return &s.Ambiguous }, 2},
		{"too large", func(s *ShadowStats) *uint64 { return &s.TooLarge }, 1},
		{"late", func(s *ShadowStats) *uint64 { return &s.Late }, 1},
		{"tracking", func(s *ShadowStats) *uint64 { return &s.TrackingRejected }, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, owner, base, _ := shadowFixture()
			epoch := c.Snapshot().CounterEpoch
			require.NotEmpty(t, epoch)
			if tt.name == "preselection" {
				c.RecordLifetimeStart(owner, 0, 5)
			}
			if tt.name == "tracking" {
				c.Selection(OwnerID{Session: 1, Generation: 2}, 1, 20)
			}
			c.mu.Lock()
			*tt.field(&c.stats) = math.MaxUint64 - tt.step
			c.addDiagnosticLocked(tt.field(&c.stats), 0)
			c.mu.Unlock()
			require.False(t, c.Snapshot().CountersSaturated)
			for n := 0; n < 2; n++ {
				sample := base
				sample.Identity[0] = byte(10 + n)
				frame := sample.Identity[:sample.IdentityLength]
				switch tt.name {
				case "tracking":
					c.Selection(OwnerID{Session: 1, Generation: uint64(n + 3)}, 0, 20)
				case "too large":
					sample.IdentityLength = 0
					c.Sample(sample, 45)
				case "late":
					c.Sample(sample, 200)
				default:
					switch tt.name {
					case "preselection":
						sample.EventMonotonicNS, sample.Generation = 10, 0
					case "publication":
						sample.EventMonotonicNS, sample.Generation = 25, 2
					case "admitted":
						sample.Reason = 1
					}
					c.Sample(sample, 45)
					if tt.name == "ambiguous" {
						c.Sample(sample, 46)
					}
					c.Observed(0, frame, 46)
					if tt.name != "incomplete" {
						c.Attributed(owner, 0, frame, 47)
					}
					c.Advance(300)
				}
				snap := c.Snapshot()
				require.Equal(t, uint64(math.MaxUint64), *tt.field(&snap))
				require.Equal(t, n == 1, snap.CountersSaturated)
				require.Equal(t, epoch, snap.CounterEpoch)
				require.Zero(t, snap.Pending)
				c.mu.Lock()
				c.addDiagnosticLocked(tt.field(&c.stats), 0)
				c.mu.Unlock()
				require.Equal(t, n == 1, c.Snapshot().CountersSaturated)
			}
		})
	}
}

func TestShadowCountersCompositeSnapshotOverflowIsPassive(t *testing.T) {
	c := NewShadowCorrelator(2, 1, 100)
	c.stats.TrackingRejected = math.MaxUint64 - 1
	c.pressure.Store(1)
	before := c.stats
	first := c.Snapshot()
	require.Equal(t, uint64(math.MaxUint64), first.TrackingRejected)
	require.False(t, first.CountersSaturated)
	c.pressure.Store(2)
	for range 3 {
		snap := c.Snapshot()
		require.Equal(t, uint64(math.MaxUint64), snap.TrackingRejected)
		require.True(t, snap.CountersSaturated)
		require.Equal(t, before, c.stats, "a read cannot mutate stored diagnostic state")
		require.False(t, c.countersSaturated.Load(), "derived overflow is local to the snapshot")
	}
}

func TestShadowCountersSampleMultiplicityCannotRestoreUniqueness(t *testing.T) {
	c, owner, sample, frame := shadowFixture()
	shadowEvidence(c, owner, sample, frame)
	key, _ := identity(0, frame)
	c.mu.Lock()
	entry := c.entries[key]
	entry.diagnosticSamples = math.MaxUint64 - 1
	c.mu.Unlock()
	c.Sample(sample, 48)
	require.False(t, c.Snapshot().CountersSaturated)
	c.Sample(sample, 49)
	require.True(t, c.Snapshot().CountersSaturated)
	for range 300 {
		c.Sample(sample, 50)
		c.Observed(0, frame, 51)
		c.Attributed(owner, 0, frame, 52)
	}
	c.mu.Lock()
	require.EqualValues(t, 2, entry.samples)
	require.EqualValues(t, 2, entry.observations)
	require.EqualValues(t, 2, entry.attributions)
	require.Equal(t, uint64(math.MaxUint64), entry.diagnosticSamples)
	require.Equal(t, ShadowUnclassified, c.classification(entry))
	c.mu.Unlock()
	c.Advance(245) // Exactly 2*ttl from first: still pending.
	require.Equal(t, 1, c.Snapshot().Pending)
	c.Advance(246)
	snap := c.Snapshot()
	require.Zero(t, snap.Pending)
	require.Equal(t, uint64(math.MaxUint64), snap.Incomplete)
	require.Equal(t, uint64(math.MaxUint64), snap.Ambiguous)
	require.Zero(t, snap.RejectedAfterPublication)
	require.Zero(t, snap.Admitted)
}

func TestShadowCountersPressureCapStillInvalidatesAndAllowsFreshEvidence(t *testing.T) {
	c, owner, sample, frame := shadowFixture()
	shadowEvidence(c, owner, sample, frame)
	epoch := c.Snapshot().CounterEpoch
	c.pressure.Store(math.MaxUint64)
	require.False(t, c.Snapshot().CountersSaturated)
	c.mu.Lock()
	before := c.evidenceEpoch.Load()
	c.Observed(0, frame, 48)
	c.Attributed(owner, 0, frame, 49)
	require.Equal(t, before+2, c.evidenceEpoch.Load(), "each refused hook must still invalidate freshness")
	require.EqualValues(t, 49, c.lossAt.Load())
	c.mu.Unlock()
	c.Advance(300)
	snap := c.Snapshot()
	require.Equal(t, uint64(math.MaxUint64), snap.TrackingRejected)
	require.True(t, snap.CountersSaturated)
	require.EqualValues(t, 1, snap.Incomplete)
	require.Zero(t, snap.RejectedAfterPublication)
	sample.EventMonotonicNS = 500
	c.Sample(sample, 505)
	c.Observed(0, frame, 506)
	c.Attributed(owner, 0, frame, 507)
	c.Advance(800)
	snap = c.Snapshot()
	require.EqualValues(t, 1, snap.RejectedAfterPublication, "diagnostic saturation is not a classification gate")
	require.True(t, snap.CountersSaturated)
	require.Equal(t, epoch, snap.CounterEpoch)
}

func TestShadowCountersDomainLimitsRetirementLifetimeAndNil(t *testing.T) {
	c := NewShadowCorrelator(1, 1, 100)
	epoch := c.Snapshot().CounterEpoch
	owner := OwnerID{Session: 1, Generation: 1}
	c.Selection(owner, 0, 20)
	c.Selection(OwnerID{Session: 1, Generation: 2}, 1, 20)
	sample := ShadowSample{SampleEvery: 1, Domain: 0, Generation: 3, EventMonotonicNS: 40, Length: 1, IdentityLength: 1, Identity: [256]byte{1}}
	c.Sample(sample, 45)
	c.Observed(1, []byte{1}, 46)
	snap := c.Snapshot()
	require.Equal(t, 1, snap.Pending)
	require.Equal(t, 1, snap.Owners)
	require.EqualValues(t, 2, snap.TrackingRejected)
	c.Finalized(owner, 100)
	c.Advance(500)
	snap = c.Snapshot()
	require.Zero(t, snap.Pending)
	require.Zero(t, snap.Owners)
	require.Equal(t, epoch, snap.CounterEpoch)
	require.EqualValues(t, 1, snap.Incomplete)
	snap.CounterEpoch = "changed"
	require.NotEqual(t, snap, c.Snapshot())
	require.NotEqual(t, epoch, NewShadowCorrelator(1, 1, 100).Snapshot().CounterEpoch)
	var absent *ShadowCorrelator
	require.Equal(t, ShadowStats{}, absent.Snapshot())
	var literal ShadowCorrelator
	require.Equal(t, ShadowStats{}, literal.Snapshot())
}

func TestShadowCountersConcurrentPressureAndCoherentSnapshots(t *testing.T) {
	c := NewShadowCorrelator(1, 1, 100)
	epoch := c.Snapshot().CounterEpoch
	c.pressure.Store(math.MaxUint64)
	c.mu.Lock()
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				c.Observed(0, []byte{1}, 10)
			}
		}()
	}
	wg.Wait() // Hooks must join even while maintenance holds the mutex.
	c.mu.Unlock()
	for range 100 {
		snap := c.Snapshot()
		require.Equal(t, epoch, snap.CounterEpoch)
		require.Equal(t, uint64(math.MaxUint64), snap.TrackingRejected)
		require.True(t, snap.CountersSaturated)
	}
	require.Zero(t, c.Snapshot().Pending)
}
