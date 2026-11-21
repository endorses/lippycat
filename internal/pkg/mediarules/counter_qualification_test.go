package mediarules

import (
	"testing"

	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/stretchr/testify/require"
)

func TestMediaStatusSharesCoreDiagnosticLifetime(t *testing.T) {
	store, control, clock := newTestStore(t)
	alias := Wrap(store.Core(), store.config)
	initial := store.Status()
	require.NotEmpty(t, initial.CounterEpoch)
	require.Equal(t, initial.CounterEpoch, store.Core().Status().CounterEpoch)
	require.Equal(t, initial, alias.Status())
	require.NoError(t, store.ApplySnapshot(control, 1, []Rule{testRule(clock, "one")}))
	require.True(t, store.Core().Match(core.Packet{}, 0).Overflow)
	generic := store.Core().Status()
	media := store.Status()
	require.Equal(t, generic.CounterEpoch, media.CounterEpoch)
	require.Equal(t, generic.CountersSaturated, media.CountersSaturated)
	require.Equal(t, generic.CandidateOverflows, media.CandidateOverflows)
	require.EqualValues(t, 1, media.CandidateOverflows)
	require.Equal(t, generic.CapacityRejections, media.CapacityRejections)
	require.Equal(t, 1, media.Rules)
	require.ErrorIs(t, store.ApplySnapshot(control, 1, nil), ErrRevision)
	require.Equal(t, store.Core().Status().StaleUpdates, alias.Status().StaleUpdates)
	require.NoError(t, store.Close())
	require.Equal(t, initial.CounterEpoch, store.Status().CounterEpoch)
	second, _, _ := newTestStore(t)
	require.NotEqual(t, initial.CounterEpoch, second.Status().CounterEpoch)
	var absent *Store
	require.Equal(t, Status{}, absent.Status())
	var literal Store
	require.Equal(t, Status{}, literal.Status())
}
