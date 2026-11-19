package dhcp

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/stretchr/testify/require"
)

func TestAssociationCountersSaturateAtActualBoundaries(t *testing.T) {
	type boundary struct {
		name    string
		field   func(*Stats) *uint64
		config  func(*Config)
		prepare func(*testing.T, *Tracker) func()
	}
	at := time.Unix(1000, 0)
	tests := []boundary{
		{"expired", func(s *Stats) *uint64 { return &s.Expired }, nil, func(t *testing.T, tr *Tracker) func() {
			var n int
			return func() {
				now := at.Add(time.Duration(n) * tr.config.Timeout)
				n++
				require.Equal(t, AssociationRequest, tr.Observe("scope", now, message(t, 1)).Status)
				tr.ExpireIdle(now.Add(tr.config.Timeout))
				require.Zero(t, tr.Stats().Entries)
				require.Zero(t, tr.Stats().Bytes)
			}
		}},
		{"evicted", func(s *Stats) *uint64 { return &s.Evicted }, func(c *Config) { c.MaxEntries = 1; c.MaxBytes = EntryBytes }, func(t *testing.T, tr *Tracker) func() {
			request := message(t, 1)
			first := tr.Observe("scope", at, request)
			require.Equal(t, AssociationRequest, first.Status)
			return func() {
				old := *request
				request.TransactionID++
				require.Equal(t, AssociationRequest, tr.Observe("scope", at, request).Status)
				reply := message(t, 2)
				reply.TransactionID = old.TransactionID
				require.Equal(t, AssociationMissing, tr.Observe("scope", at, reply).Status)
				reply.TransactionID = request.TransactionID
				require.Equal(t, AssociationUnique, tr.Observe("scope", at, reply).Status)
				require.Equal(t, 1, tr.Stats().Entries)
				require.Equal(t, EntryBytes, tr.Stats().Bytes)
			}
		}},
		{"capacity_suppressed", func(s *Stats) *uint64 { return &s.CapacitySuppressed }, func(c *Config) { c.MaxBytes = EntryBytes - 1 }, func(t *testing.T, tr *Tracker) func() {
			return func() {
				require.Equal(t, AssociationCapacitySuppressed, tr.Observe("scope", at, message(t, 1)).Status)
				require.Zero(t, tr.Stats().Entries)
				require.Zero(t, tr.Stats().Bytes)
			}
		}},
		{"ambiguous", func(s *Stats) *uint64 { return &s.Ambiguous }, nil, func(t *testing.T, tr *Tracker) func() {
			request := message(t, 1)
			request.ClientIdentifier = []byte{0, 1}
			first := tr.Observe("scope", at, request)
			request.ClientIdentifier = []byte{0, 2}
			second := tr.Observe("scope", at, request)
			require.NotEqual(t, first.ID, second.ID)
			reply := message(t, 2)
			return func() {
				require.Equal(t, AssociationAmbiguous, tr.Observe("scope", at, reply).Status)
				specific := *reply
				specific.ClientIdentifier = []byte{0, 1}
				require.Equal(t, first.ID, tr.Observe("scope", at, &specific).ID)
				require.Equal(t, 2, tr.Stats().Entries)
				require.Equal(t, 2*EntryBytes, tr.Stats().Bytes)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			if tc.config != nil {
				tc.config(&cfg)
			}
			calls := 0
			var tr *Tracker
			var err error
			tr, err = NewTrackerWithCounterObserver(cfg, func() { calls++; require.True(t, tr.stats.CountersSaturated, "marker must publish before observation") })
			require.NoError(t, err)
			run := tc.prepare(t, tr)
			epoch := tr.Stats().CounterEpoch
			require.NotEmpty(t, epoch)
			*tc.field(&tr.stats) = math.MaxUint64 - 1
			run()
			stats := tr.Stats()
			require.Equal(t, uint64(math.MaxUint64), *tc.field(&stats))
			require.False(t, stats.CountersSaturated, "exact max is representable")
			require.Zero(t, calls)
			run()
			stats = tr.Stats()
			require.Equal(t, uint64(math.MaxUint64), *tc.field(&stats))
			require.True(t, stats.CountersSaturated)
			require.Equal(t, 1, calls)
			run()
			require.Equal(t, 1, calls)
			require.Equal(t, epoch, tr.Stats().CounterEpoch)
			tr.ResetDomain(clockdomain.Live)
			reset := tr.Stats()
			require.Equal(t, stats.CounterEpoch, reset.CounterEpoch)
			require.Equal(t, uint64(math.MaxUint64), *tc.field(&reset))
			require.True(t, reset.CountersSaturated)
			require.Zero(t, reset.Entries)
			require.Zero(t, reset.Bytes)
			tr.Reset()
			require.Equal(t, reset, tr.Stats())
			run = tc.prepare(t, tr)
			run()
			require.Equal(t, 1, calls)
			other := tracker(t, cfg)
			require.NotEqual(t, epoch, other.Stats().CounterEpoch)
			require.False(t, other.Stats().CountersSaturated)
		})
	}
}

func TestAssociationCounterMetadataSurvivesDomainAndFullReset(t *testing.T) {
	tr := tracker(t, DefaultConfig())
	at := time.Unix(1000, 0)
	request := message(t, 1)
	tr.ObserveDomain(clockdomain.Live, "scope", at, request)
	tr.ObserveDomain(clockdomain.Replay, "scope", at, request)
	tr.stats.Expired = 7
	tr.stats.Evicted = 8
	tr.stats.CapacitySuppressed = 9
	tr.stats.Ambiguous = 10
	tr.stats.CountersSaturated = true
	before := tr.Stats()
	tr.ResetDomain(clockdomain.Replay)
	after := tr.Stats()
	want := before
	want.Entries = 1
	want.Bytes = EntryBytes
	require.Equal(t, want, after)
	require.Equal(t, AssociationUnique, tr.Observe("scope", at, message(t, 2)).Status)
	tr.Reset()
	want.Entries = 0
	want.Bytes = 0
	require.Equal(t, want, tr.Stats())
	require.Equal(t, AssociationMissing, tr.Observe("scope", at, message(t, 2)).Status)
	require.Equal(t, AssociationRequest, tr.Observe("scope", at, request).Status)
	detached := tr.Stats()
	detached.CounterEpoch = "mutated"
	detached.Expired = 0
	require.Equal(t, before.CounterEpoch, tr.Stats().CounterEpoch)
	require.EqualValues(t, 7, tr.Stats().Expired)
}

func TestAssociationCounterObserverAndSnapshotsConcurrent(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxBytes = EntryBytes - 1
	var calls atomic.Int32
	tr, err := NewTrackerWithCounterObserver(cfg, func() { calls.Add(1) })
	require.NoError(t, err)
	tr.stats.CapacitySuppressed = math.MaxUint64 - 1
	epoch := tr.Stats().CounterEpoch
	request := message(t, 1)
	at := time.Unix(1000, 0)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if status := tr.Observe("scope", at, request).Status; status != AssociationCapacitySuppressed {
					t.Errorf("unexpected status: %s", status)
				}
				sample := tr.Stats()
				if sample.CounterEpoch != epoch || sample.Entries != 0 || sample.Bytes != 0 {
					t.Errorf("invalid sample: %+v", sample)
				}
			}
		}()
	}
	wg.Wait()
	stats := tr.Stats()
	require.Equal(t, uint64(math.MaxUint64), stats.CapacitySuppressed)
	require.True(t, stats.CountersSaturated)
	require.EqualValues(t, 1, calls.Load())
	before := stats
	for range 10 {
		require.Equal(t, before, tr.Stats())
	}
}
