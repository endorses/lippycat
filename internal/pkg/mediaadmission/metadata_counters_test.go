package mediaadmission

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func metadataCounterStore(t *testing.T, cfg Config) *MetadataStore {
	t.Helper()
	s, err := NewMetadataStore(cfg)
	require.NoError(t, err)
	return s
}

func TestMetadataCountersActualBoundariesExactMaximumAndOverflow(t *testing.T) {
	now := time.Unix(100, 0)
	for _, tt := range []struct {
		name  string
		field func(*MetadataStats) *uint64
		act   func(*testing.T, *MetadataStore, uint64)
	}{
		{"evicted", func(s *MetadataStats) *uint64 { return &s.Evicted }, func(t *testing.T, s *MetadataStore, n uint64) {
			require.NoError(t, s.Observe(dialog(n+1), []EndpointKey{ep(0, 10000)}, now))
			require.Equal(t, 1, s.Stats().Dialogs)
		}},
		{"expired", func(s *MetadataStats) *uint64 { return &s.Expired }, func(t *testing.T, s *MetadataStore, n uint64) {
			require.NoError(t, s.Observe(dialog(n+10), []EndpointKey{ep(0, 10000)}, now))
			require.Equal(t, 1, s.Expire(now.Add(s.config.PendingTTL)))
			require.Zero(t, s.Stats().Dialogs)
		}},
		{"rejected", func(s *MetadataStats) *uint64 { return &s.Rejected }, func(t *testing.T, s *MetadataStore, _ uint64) {
			require.Error(t, s.Observe(DialogKey{}, nil, now))
			require.Zero(t, s.Stats().Dialogs)
		}},
		{"promotion misses", func(s *MetadataStats) *uint64 { return &s.PromotionMisses }, func(t *testing.T, s *MetadataStore, _ uint64) {
			_, ok := s.TakeRecord(dialog(99), now)
			require.False(t, ok)
		}},
		{"promotions", func(s *MetadataStats) *uint64 { return &s.Promotions }, func(t *testing.T, s *MetadataStore, n uint64) {
			key := dialog(n + 10)
			require.NoError(t, s.Observe(key, []EndpointKey{ep(0, 10000)}, now))
			record, ok := s.TakeRecord(key, now)
			require.True(t, ok)
			require.Equal(t, key, record.Key)
			require.True(t, record.Complete)
			require.Equal(t, []EndpointKey{ep(0, 10000)}, record.Endpoints)
			require.Zero(t, s.Stats().Dialogs)
		}},
		{"selected rejected", func(s *MetadataStats) *uint64 { return &s.SelectedRejected }, func(t *testing.T, s *MetadataStore, _ uint64) {
			require.ErrorIs(t, s.ReserveSelectedDerivation(SelectedDerivationUsage{}, SelectedDerivationUsage{Contexts: s.config.PendingDialogCapacity + 1}), ErrCapacity)
			require.Zero(t, s.Stats().SelectedContexts)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.PendingDialogCapacity = 1
			s := metadataCounterStore(t, cfg)
			if tt.name == "evicted" {
				require.NoError(t, s.Observe(dialog(1), []EndpointKey{ep(0, 10000)}, now))
			}
			epoch := s.Stats().CounterEpoch
			require.NotEmpty(t, epoch)
			s.mu.Lock()
			*tt.field(&s.stats) = math.MaxUint64 - 1
			s.mu.Unlock()
			tt.act(t, s, 1)
			snap := s.Stats()
			require.Equal(t, uint64(math.MaxUint64), *tt.field(&snap))
			require.False(t, snap.CountersSaturated)
			s.mu.Lock()
			s.addCounter(tt.field(&s.stats), 0)
			s.mu.Unlock()
			require.False(t, s.Stats().CountersSaturated)
			tt.act(t, s, 2)
			snap = s.Stats()
			require.Equal(t, uint64(math.MaxUint64), *tt.field(&snap))
			require.True(t, snap.CountersSaturated)
			s.mu.Lock()
			s.addCounter(tt.field(&s.stats), 0)
			s.mu.Unlock()
			require.True(t, s.Stats().CountersSaturated)
			require.Equal(t, epoch, snap.CounterEpoch)
		})
	}
}

func TestMetadataCountersClearPreservesSharedReservationLifetime(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PendingDialogCapacity = 2
	cfg.PendingEndpointCapacity = 2
	cfg.PendingBytes = 4096
	s := metadataCounterStore(t, cfg)
	epoch := s.Stats().CounterEpoch
	left := SelectedDerivationUsage{Contexts: 1, Bytes: 512, Endpoints: 1}
	right := left
	require.NoError(t, s.ReserveSelectedDerivation(SelectedDerivationUsage{}, left))
	require.NoError(t, s.ReserveSelectedDerivation(SelectedDerivationUsage{}, right))
	before := s.Stats()
	require.ErrorIs(t, s.ReserveSelectedDerivation(SelectedDerivationUsage{}, left), ErrCapacity)
	after := s.Stats()
	require.Equal(t, before.SelectedContexts, after.SelectedContexts)
	require.Equal(t, before.SelectedEndpoints, after.SelectedEndpoints)
	require.Equal(t, before.SelectedBytes, after.SelectedBytes)
	require.EqualValues(t, 1, after.SelectedRejected)
	// Domain bridges share the same bounded store but their identities stay distinct.
	leftKey, rightKey := dialog(1), dialog(1)
	leftKey.Domain, rightKey.Domain = 1, 2
	now := time.Unix(100, 0)
	require.NoError(t, s.Observe(leftKey, []EndpointKey{ep(1, 10000)}, now))
	require.NoError(t, s.Observe(rightKey, []EndpointKey{ep(2, 10000)}, now))
	result, ok := s.TakeRecord(leftKey, now)
	require.True(t, ok)
	require.Equal(t, leftKey, result.Key)
	require.Len(t, s.Candidates(2, 1, rightKey.CallID, now), 1)
	replay := SelectedDerivationUsage{Contexts: 1, Bytes: 128}
	require.NoError(t, s.ReserveReplayGuards(SelectedDerivationUsage{}, replay))
	prior := s.Stats()
	s.Clear()
	cleared := s.Stats()
	require.Equal(t, epoch, cleared.CounterEpoch)
	require.Equal(t, prior.Promotions, cleared.Promotions)
	require.Equal(t, prior.SelectedRejected, cleared.SelectedRejected)
	require.Zero(t, cleared.Dialogs)
	require.Zero(t, cleared.Endpoints)
	require.Zero(t, cleared.Bytes)
	require.Empty(t, s.Candidates(2, 1, rightKey.CallID, now))
	require.Equal(t, prior.SelectedContexts, cleared.SelectedContexts)
	require.Equal(t, prior.ReplayContexts, cleared.ReplayContexts)
	require.NoError(t, s.ReserveSelectedDerivation(left, SelectedDerivationUsage{}))
	require.NoError(t, s.ReserveSelectedDerivation(right, SelectedDerivationUsage{}))
	require.NoError(t, s.ReserveReplayGuards(replay, SelectedDerivationUsage{}))
	require.Zero(t, s.Stats().SelectedContexts)
	require.Zero(t, s.Stats().ReplayContexts)
	require.Equal(t, epoch, s.Stats().CounterEpoch)
	require.NotEqual(t, epoch, metadataCounterStore(t, cfg).Stats().CounterEpoch)
}

func TestMetadataCountersNilLiteralDetachedConcurrentSnapshots(t *testing.T) {
	var absent *MetadataStore
	require.Equal(t, MetadataStats{}, absent.Stats())
	var literal MetadataStore
	require.Equal(t, MetadataStats{}, literal.Stats())
	s := metadataCounterStore(t, DefaultConfig())
	epoch := s.Stats().CounterEpoch
	s.mu.Lock()
	s.stats.PromotionMisses = math.MaxUint64
	s.mu.Unlock()
	var wg sync.WaitGroup
	for n := uint64(1); n <= 8; n++ {
		wg.Add(1)
		go func(n uint64) {
			defer wg.Done()
			for range 50 {
				_, ok := s.TakeRecord(dialog(n), time.Unix(100, 0))
				if ok {
					t.Error("missing record was promoted")
					return
				}
				snap := s.Stats()
				if snap.CounterEpoch != epoch || snap.PromotionMisses != math.MaxUint64 || !snap.CountersSaturated {
					t.Errorf("incoherent snapshot: %+v", snap)
					return
				}
			}
		}(n)
	}
	wg.Wait()
	snap := s.Stats()
	snap.CounterEpoch = "changed"
	snap.CountersSaturated = false
	require.NotEqual(t, snap, s.Stats())
	s.Clear()
	require.True(t, s.Stats().CountersSaturated)
	require.Equal(t, epoch, s.Stats().CounterEpoch)
}
