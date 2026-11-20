package tcpsipcount

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func field(s Snapshot, k Kind) uint64 {
	switch k {
	case EstablishedIdleRetentions:
		return s.EstablishedIdleRetentions
	case PreRearmDiscardedChunks:
		return s.PreRearmDiscardedChunks
	case RearmRejectedChunks:
		return s.RearmRejectedChunks
	case RearmKeepaliveChunks:
		return s.RearmKeepaliveChunks
	case OrphanControls:
		return s.OrphanControls
	case AcceptRejectedControls:
		return s.AcceptRejectedControls
	case ReplacementDroppedBytes:
		return s.ReplacementDroppedBytes
	default:
		return 0
	}
}

func TestOwnerEachCounterExactMaximumAndStickyOverflow(t *testing.T) {
	for kind := EstablishedIdleRetentions; kind <= ReplacementDroppedBytes; kind++ {
		t.Run(string(rune('A'+kind)), func(t *testing.T) {
			o := New()
			epoch := o.Snapshot().CounterEpoch
			require.NotEmpty(t, epoch)
			o.Add(kind, math.MaxUint64)
			require.Equal(t, uint64(math.MaxUint64), field(o.Snapshot(), kind))
			require.False(t, o.Snapshot().CountersSaturated)
			o.Add(kind, 0)
			require.False(t, o.Snapshot().CountersSaturated)
			o.Add(kind, 1)
			o.Add(kind, 0)
			s := o.Snapshot()
			require.True(t, s.CountersSaturated)
			require.Equal(t, uint64(math.MaxUint64), field(s, kind))
			require.Equal(t, epoch, s.CounterEpoch)
			for other := EstablishedIdleRetentions; other <= ReplacementDroppedBytes; other++ {
				if other != kind {
					require.Zero(t, field(s, other))
				}
			}
		})
	}
}

func TestOwnerPassiveNilLiteralAndDetachedSnapshots(t *testing.T) {
	var absent *Owner
	absent.Add(OrphanControls, 1)
	require.Equal(t, Snapshot{}, absent.Snapshot())
	var literal Owner
	literal.Add(OrphanControls, 2)
	require.Empty(t, literal.Snapshot().CounterEpoch)
	require.EqualValues(t, 2, literal.Snapshot().OrphanControls)
	o := New()
	require.NotEqual(t, o.Snapshot().CounterEpoch, New().Snapshot().CounterEpoch)
	o.Add(Kind(255), math.MaxUint64)
	s := o.Snapshot()
	require.False(t, s.CountersSaturated)
	s.CounterEpoch, s.OrphanControls, s.CountersSaturated = "changed", 99, true
	require.NotEqual(t, s, o.Snapshot())
}

func TestOwnerConcurrentSnapshotsKeepCountAndMarkerCoherent(t *testing.T) {
	o := New()
	o.Add(OrphanControls, math.MaxUint64)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				o.Add(OrphanControls, 1)
				o.Add(ReplacementDroppedBytes, 1)
				s := o.Snapshot()
				if s.OrphanControls != math.MaxUint64 || !s.CountersSaturated || s.CounterEpoch == "" {
					t.Errorf("incoherent snapshot: %+v", s)
					return
				}
			}
		}()
	}
	wg.Wait()
	require.EqualValues(t, 800, o.Snapshot().ReplacementDroppedBytes)
}
