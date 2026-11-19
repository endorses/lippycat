package ntp

import (
	"fmt"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestAssociationDiagnosticCounterBoundariesUseRealOutcomes(t *testing.T) {
	src, dst := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	at := time.Unix(100, 0)
	request := func(raw uint64) *Observation { return &Observation{Mode: 3, Transmit: Timestamp{Raw: raw}} }
	for _, name := range []string{"expired", "evicted", "capacity", "ambiguous", "ambiguous response", "missing shape", "missing raw", "missing response", "late expired", "late reordered"} {
		t.Run(name, func(t *testing.T) {
			cfg := Config{MaxEntries: 1, MaxBytes: AssociationEntryBytes, Timeout: time.Minute}
			if name == "capacity" {
				cfg.MaxBytes = AssociationEntryBytes - 1
			}
			var a *Associator
			calls := 0
			var err error
			a, err = NewAssociatorWithCounterObserver(cfg, func() {
				calls++
				if a.mu.TryLock() {
					a.mu.Unlock()
					t.Error("overflow observer must run under owner mutex")
				}
				require.True(t, a.stats.CountersSaturated, "marker precedes observation")
			})
			require.NoError(t, err)
			epoch := a.Stats().CounterEpoch
			require.NotEmpty(t, epoch)
			var counter *uint64
			var trigger func() AssociationStatus
			switch name {
			case "expired":
				counter = &a.stats.Expired
				next := at
				trigger = func() AssociationStatus {
					require.Equal(t, AssociationRequest, a.ObserveDomain(clockdomain.Live, "scope", src, dst, next, request(1)).Status)
					next = next.Add(cfg.Timeout)
					a.AdvanceDomain(clockdomain.Live, next)
					require.Zero(t, a.Stats().Entries)
					return AssociationExpired
				}
			case "evicted":
				counter = &a.stats.Evicted
				require.Equal(t, AssociationRequest, a.Observe("scope", src, dst, at, request(1)).Status)
				raw := uint64(1)
				trigger = func() AssociationStatus { raw++; return a.Observe("scope", src, dst, at, request(raw)).Status }
			case "capacity":
				counter = &a.stats.CapacitySuppressed
				trigger = func() AssociationStatus { return a.Observe("scope", src, dst, at, request(1)).Status }
			case "ambiguous", "ambiguous response":
				counter = &a.stats.Ambiguous
				require.Equal(t, AssociationRequest, a.Observe("scope", src, dst, at, request(1)).Status)
				if name == "ambiguous response" {
					require.Equal(t, AssociationAmbiguous, a.Observe("scope", src, dst, at, request(1)).Status)
					trigger = func() AssociationStatus {
						return a.Observe("scope", dst, src, at, &Observation{Mode: 4, Origin: Timestamp{Raw: 1}}).Status
					}
				} else {
					trigger = func() AssociationStatus { return a.Observe("scope", src, dst, at, request(1)).Status }
				}
			case "missing shape":
				counter = &a.stats.Missing
				trigger = func() AssociationStatus {
					o := request(1)
					o.Partial = true
					return a.Observe("scope", src, dst, at, o).Status
				}
			case "missing raw":
				counter = &a.stats.Missing
				trigger = func() AssociationStatus { return a.Observe("scope", src, dst, at, request(0)).Status }
			case "missing response":
				counter = &a.stats.Missing
				trigger = func() AssociationStatus {
					return a.Observe("scope", dst, src, at, &Observation{Mode: 4, Origin: Timestamp{Raw: 1}}).Status
				}
			case "late expired", "late reordered":
				counter = &a.stats.Late
				a.AdvanceDomain(clockdomain.Live, at.Add(cfg.Timeout))
				late := at
				if name == "late reordered" {
					late = at.Add(cfg.Timeout - time.Second)
				}
				trigger = func() AssociationStatus { return a.Observe("scope", src, dst, late, request(1)).Status }
			}
			*counter = math.MaxUint64 - 1
			want := AssociationMissing
			switch name {
			case "expired", "late expired", "late reordered":
				want = AssociationExpired
			case "evicted":
				want = AssociationRequest
			case "capacity":
				want = AssociationCapacitySuppressed
			case "ambiguous", "ambiguous response":
				want = AssociationAmbiguous
			}
			require.Equal(t, want, trigger())
			require.EqualValues(t, uint64(math.MaxUint64), *counter)
			require.False(t, a.Stats().CountersSaturated, "reaching exact maximum is still representable")
			require.Zero(t, calls)
			require.Equal(t, want, trigger(), "diagnostic overflow cannot change the actual association outcome")
			require.EqualValues(t, uint64(math.MaxUint64), *counter)
			require.True(t, a.Stats().CountersSaturated)
			require.Equal(t, 1, calls)
			require.Equal(t, want, trigger())
			require.Equal(t, 1, calls, "only the first overflow notifies this owner")
			before := a.Stats()
			clocks := a.clocks
			entries := make(map[[32]byte]associationEntry, len(a.entries))
			for k, v := range a.entries {
				entries[k] = v
			}
			recency := a.recency
			for range 3 {
				require.Equal(t, before, a.Stats())
			}
			require.Equal(t, clocks, a.clocks)
			require.Equal(t, entries, a.entries)
			require.Equal(t, recency, a.recency)
			require.Equal(t, epoch, before.CounterEpoch)
			require.LessOrEqual(t, before.Entries, cfg.MaxEntries)
			require.Equal(t, int64(before.Entries)*AssociationEntryBytes, before.Bytes)
			require.LessOrEqual(t, before.Bytes, cfg.MaxBytes)
		})
	}
}

func TestAssociationCounterEpochAndOverflowSurviveDomainAndOwnerReset(t *testing.T) {
	var calls int
	a, err := NewAssociatorWithCounterObserver(DefaultConfig(), func() { calls++ })
	require.NoError(t, err)
	src, dst := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	at := time.Unix(100, 0)
	req := &Observation{Mode: 3, Transmit: Timestamp{Raw: 1}}
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		require.Equal(t, AssociationRequest, a.ObserveDomain(domain, "scope", src, dst, at, req).Status)
	}
	a.stats.Missing = math.MaxUint64
	require.Equal(t, AssociationMissing, a.ObserveDomain(clockdomain.Live, "", src, dst, at, req).Status)
	before := a.Stats()
	require.Equal(t, 1, calls)
	a.ResetDomain(clockdomain.Replay)
	after := a.Stats()
	require.Equal(t, 1, after.Entries)
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Equal(t, before.Missing, after.Missing)
	require.True(t, after.CountersSaturated)
	require.Equal(t, associationClock{}, a.clocks[clockdomain.Replay])
	a.Reset()
	after = a.Stats()
	require.Zero(t, after.Entries)
	require.Zero(t, after.Bytes)
	require.Equal(t, [clockdomain.Count]associationClock{}, a.clocks)
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Equal(t, before.Missing, after.Missing)
	require.True(t, after.CountersSaturated)
	// Reset releases association state but does not open another diagnostic owner.
	require.Equal(t, AssociationRequest, a.ObserveDomain(clockdomain.Replay, "scope", src, dst, at, req).Status)
	require.Equal(t, AssociationMissing, a.ObserveDomain(clockdomain.Live, "", src, dst, at, req).Status)
	require.Equal(t, 1, calls)
	// A later different reason has the same owner marker, not a second observer.
	a.stats.Late = math.MaxUint64
	a.AdvanceDomain(clockdomain.Live, at.Add(a.cfg.Timeout))
	require.Equal(t, AssociationExpired, a.ObserveDomain(clockdomain.Live, "scope", src, dst, at, req).Status)
	require.EqualValues(t, uint64(math.MaxUint64), a.Stats().Late)
	require.Equal(t, 1, calls)
	other, err := NewAssociator(DefaultConfig())
	require.NoError(t, err)
	require.NotEmpty(t, other.Stats().CounterEpoch)
	require.NotEqual(t, before.CounterEpoch, other.Stats().CounterEpoch)
	require.False(t, other.Stats().CountersSaturated)
	require.Zero(t, other.Stats().Missing)
}

func TestAssociationConcurrentDiagnosticsCannotChangeSelectionOrBounds(t *testing.T) {
	var calls atomic.Int32
	a, err := NewAssociatorWithCounterObserver(Config{MaxEntries: 4, MaxBytes: 4 * AssociationEntryBytes, Timeout: time.Minute}, func() { calls.Add(1) })
	require.NoError(t, err)
	a.stats.Missing = math.MaxUint64 - 1
	epoch := a.Stats().CounterEpoch
	src, dst := netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:123")
	at := time.Unix(100, 0)
	var workers sync.WaitGroup
	for worker := range 8 {
		workers.Go(func() {
			for i := range 30 {
				req := &Observation{Mode: 3, Transmit: Timestamp{Raw: uint64(worker*30 + i + 1)}}
				require.Equal(t, AssociationRequest, a.ObserveDomain(clockdomain.Live, fmt.Sprint(worker), src, dst, at, req).Status)
				require.Equal(t, AssociationMissing, a.ObserveDomain(clockdomain.Live, "", src, dst, at, req).Status)
				snapshot := a.Stats()
				require.Equal(t, epoch, snapshot.CounterEpoch)
				require.LessOrEqual(t, snapshot.Entries, 4)
				require.LessOrEqual(t, snapshot.Bytes, 4*AssociationEntryBytes)
			}
		})
	}
	workers.Wait()
	require.EqualValues(t, uint64(math.MaxUint64), a.Stats().Missing)
	require.True(t, a.Stats().CountersSaturated)
	require.EqualValues(t, 1, calls.Load())
}
