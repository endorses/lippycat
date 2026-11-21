package learnedrules

import (
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStoreDiagnosticCountersActualBoundaries(t *testing.T) {
	for _, name := range []string{"expired", "stale", "resync", "capacity", "candidate"} {
		t.Run(name, func(t *testing.T) {
			store, control, clock := setup(t)
			var count *uint64
			var trigger func(int)
			switch name {
			case "expired":
				first, second := binding(clock, "first"), binding(clock, "second")
				second.ExpiresAt = clock.Now().Add(20 * time.Second)
				require.NoError(t, store.ApplySnapshot(control, 1, []Binding{first, second}))
				count = &store.status.Expired
				trigger = func(i int) {
					clock.advance(10 * time.Second)
					require.Len(t, store.Match(testPacket(), 2).Bindings, 1-i, "only the still-live rule may resolve before maintenance")
					require.NoError(t, store.Sweep())
					require.Equal(t, 1-i, store.Status().Rules)
				}
			case "stale":
				require.NoError(t, store.ApplySnapshot(control, 1, nil))
				count = &store.status.StaleUpdates
				trigger = func(int) {
					before := store.Snapshot()
					require.ErrorIs(t, store.ApplySnapshot(control, 1, nil), ErrRevision)
					require.Equal(t, before, store.Snapshot())
				}
			case "resync":
				count = &store.status.Resyncs
				trigger = func(i int) {
					reset, closed := 0, 0
					resync := false
					_, err := store.SubscribeSink(func(Change) bool { return false }, func(change Change) { resync = change.ResyncRequired; reset++ }, func() { closed++ })
					require.NoError(t, err)
					require.NoError(t, store.ApplySnapshot(control, Revision(i+1), nil))
					require.Equal(t, 1, reset)
					require.True(t, resync)
					require.Equal(t, 1, closed)
					require.Zero(t, store.Status().Subscribers)
				}
			case "capacity":
				for range 2 {
					_, err := store.Subscribe()
					require.NoError(t, err)
				}
				count = &store.status.CapacityRejections
				trigger = func(int) {
					_, err := store.Subscribe()
					require.ErrorIs(t, err, ErrCapacity)
					require.Equal(t, 2, store.Status().Subscribers)
				}
			case "candidate":
				require.NoError(t, store.ApplySnapshot(control, 1, []Binding{binding(clock, "first"), binding(clock, "second")}))
				count = &store.status.CandidateOverflows
				trigger = func(int) {
					result := store.Match(testPacket(), 1)
					require.True(t, result.Overflow)
					require.Empty(t, result.Bindings, "overflow must close the complete candidate set")
					require.Len(t, store.Match(testPacket(), 2).Bindings, 2)
				}
			}
			store.mu.Lock()
			*count = math.MaxUint64 - 1
			epoch := store.status.CounterEpoch
			store.addDiagnosticLocked(count, 0)
			store.mu.Unlock()
			require.NotEmpty(t, epoch)
			require.False(t, store.Status().CountersSaturated)
			for i := 0; i < 2; i++ {
				trigger(i)
				snapshot := store.Status()
				require.Equal(t, epoch, snapshot.CounterEpoch)
				require.Equal(t, i == 1, snapshot.CountersSaturated)
				store.mu.Lock()
				value := *count
				store.mu.Unlock()
				require.Equal(t, uint64(math.MaxUint64), value)
			}
			store.mu.Lock()
			before := store.status
			store.addDiagnosticLocked(count, 0)
			after := store.status
			store.mu.Unlock()
			require.Equal(t, before, after)
		})
	}
}

func TestStoreDiagnosticLifetimeDoesNotReplaceControlAuthority(t *testing.T) {
	store, first, clock := setup(t)
	epoch := store.Status().CounterEpoch
	require.NoError(t, store.ApplySnapshot(first, 1, []Binding{binding(clock, "first")}))
	require.True(t, store.Match(testPacket(), 0).Overflow)
	before := store.Status()
	second, err := store.StartSession("central", Session{"central", 1})
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	require.Equal(t, epoch, store.Status().CounterEpoch)
	require.Equal(t, before.CandidateOverflows, store.Status().CandidateOverflows)
	require.ErrorIs(t, store.ApplySnapshot(first, 2, nil), ErrSession)
	require.Empty(t, store.Match(testPacket(), 2).Bindings, "reconnect must stay unavailable until complete snapshot")
	require.NoError(t, store.ApplySnapshot(second, 1, []Binding{binding(clock, "first")}))
	require.Len(t, store.Match(testPacket(), 2).Bindings, 1)
	next, err := store.StartSession("central", Session{"central", 2})
	require.NoError(t, err)
	fresh := binding(clock, "new")
	fresh.Session.Generation = 2
	require.NoError(t, store.ApplySnapshot(next, 1, []Binding{fresh}))
	current := store.Status()
	require.Equal(t, epoch, current.CounterEpoch)
	require.EqualValues(t, 2, current.Session.Generation)
	require.Equal(t, current.CounterEpoch, store.StatusForAdapter("diagnostic").CounterEpoch)
	require.Equal(t, 1, store.StatusForAdapter("diagnostic").Rules)
	require.Zero(t, store.StatusForAdapter("other").Rules)
	require.NoError(t, store.Close())
	require.Equal(t, epoch, store.Status().CounterEpoch)
	other, _, _ := setup(t)
	require.NotEqual(t, epoch, other.Status().CounterEpoch)
	var nilStore *Store
	require.Equal(t, Status{}, nilStore.Status())
	require.Equal(t, Status{}, nilStore.StatusForAdapter("diagnostic"))
	var literal Store
	require.Equal(t, Status{}, literal.Status())
	require.Equal(t, Status{}, literal.StatusForAdapter("diagnostic"))
}

func TestStoreDiagnosticConcurrentPassiveSnapshots(t *testing.T) {
	store, _, _ := setup(t)
	epoch := store.Status().CounterEpoch
	sequence := store.Status().Sequence
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				store.Match(testPacket(), 0)
			}
		}()
	}
	for range 100 {
		snapshot := store.StatusForAdapter("diagnostic")
		require.Equal(t, epoch, snapshot.CounterEpoch)
		require.Zero(t, snapshot.Rules)
		require.Equal(t, sequence, snapshot.Sequence)
		require.False(t, snapshot.CountersSaturated)
	}
	wg.Wait()
	require.EqualValues(t, 400, store.Status().CandidateOverflows)
}
