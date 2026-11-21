package mediaadmission

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestControllerCountersActualBoundaries(t *testing.T) {
	for _, name := range []string{"update", "control", "recovery", "stale"} {
		t.Run(name, func(t *testing.T) {
			controller, backend := testController(t, nil)
			t.Cleanup(func() { require.NoError(t, controller.Close(context.Background())) })
			controller.mu.Lock()
			scope := controller.scopes[0]
			var counter *uint64
			switch name {
			case "update":
				counter = &scope.status.UpdateErrors
			case "control":
				counter = &scope.status.ControlErrors
			case "recovery":
				counter = &scope.status.Recoveries
			case "stale":
				counter = &scope.status.StaleUpdates
			}
			*counter = math.MaxUint64 - 1
			scope.addDiagnosticCounter(counter, 0)
			controller.publishStatusLocked()
			controller.mu.Unlock()
			before := controller.Status()[0]
			require.NotEmpty(t, before.CounterEpoch)
			require.False(t, before.CountersSaturated)
			for i := 0; i < 2; i++ {
				switch name {
				case "update":
					backend.mu.Lock()
					backend.failures["list"] = 1
					backend.mu.Unlock()
					require.Error(t, controller.Reconcile(t.Context(), 0))
				case "control":
					backend.mu.Lock()
					backend.failures["control"] = 1
					backend.mu.Unlock()
					require.Error(t, controller.Reconcile(t.Context(), 0))
				case "recovery":
					backend.mu.Lock()
					backend.failures["list"] = 1
					backend.mu.Unlock()
					require.Error(t, controller.Reconcile(t.Context(), 0))
					require.NoError(t, controller.Reconcile(t.Context(), 0))
					require.Equal(t, StateEnforcing, controller.Status()[0].State)
				case "stale":
					require.ErrorIs(t, controller.UpdateOwner(t.Context(), 0, OwnerID{}, []EndpointKey{ep(0, 10000)}), ErrStaleOwner)
				}
				snapshot := controller.Status()[0]
				require.Equal(t, before.CounterEpoch, snapshot.CounterEpoch)
				require.Equal(t, i == 1, snapshot.CountersSaturated)
				controller.mu.Lock()
				value := *counter
				controller.mu.Unlock()
				require.Equal(t, uint64(math.MaxUint64), value)
				require.Equal(t, before.DesiredGeneration, snapshot.DesiredGeneration)
				require.Equal(t, before.InstalledGeneration, snapshot.InstalledGeneration)
				require.Zero(t, snapshot.Owners)
				require.Zero(t, snapshot.DesiredEndpoints)
				require.Zero(t, snapshot.InstalledEndpoints)
			}
			controller.mu.Lock()
			beforeZero := scope.status
			scope.addDiagnosticCounter(counter, 0)
			afterZero := scope.status
			controller.mu.Unlock()
			require.Equal(t, beforeZero, afterZero)
			require.NoError(t, controller.Close(t.Context()))
			closed := controller.Status()[0]
			require.Equal(t, before.CounterEpoch, closed.CounterEpoch)
			require.True(t, closed.CountersSaturated)
			require.Equal(t, StateClosed, closed.State)
			require.Zero(t, closed.Owners)
		})
	}
}

func TestControllerCountersIndependentScopesAndAuthority(t *testing.T) {
	controller, backend := testController(t, func(config *Config) { config.InterfaceDomains = map[string]DomainID{"other": 1} })
	t.Cleanup(func() { require.NoError(t, controller.Close(context.Background())) })
	before := controller.Status()
	require.Len(t, before, 2)
	require.NotEmpty(t, before[0].CounterEpoch)
	require.NotEqual(t, before[0].CounterEpoch, before[1].CounterEpoch)
	controller.mu.Lock()
	session := controller.session
	controller.scopes[0].status.StaleUpdates = math.MaxUint64
	controller.publishStatusLocked()
	controller.mu.Unlock()
	require.ErrorIs(t, controller.EndOwner(t.Context(), 0, OwnerID{}), ErrStaleOwner)
	after := controller.Status()
	require.True(t, after[0].CountersSaturated)
	require.False(t, after[1].CountersSaturated)
	require.Zero(t, after[1].StaleUpdates)
	owner := begin(t, controller, 1, "call")
	require.NoError(t, controller.UpdateOwner(t.Context(), 1, owner, []EndpointKey{ep(1, 10000)}))
	current := controller.Status()[1]
	require.Equal(t, before[1].CounterEpoch, current.CounterEpoch)
	require.Equal(t, 1, current.Owners)
	require.Equal(t, 1, current.DesiredEndpoints)
	require.Equal(t, 1, current.InstalledEndpoints)
	require.Equal(t, current.DesiredGeneration, current.InstalledGeneration)
	require.Equal(t, current.InstalledGeneration, current.LastConfirmed.Generation)
	controller.mu.Lock()
	currentSession := controller.session
	controller.mu.Unlock()
	require.Equal(t, session, currentSession)
	backend.mu.Lock()
	_, present := backend.endpoints[ep(1, 10000)]
	backend.mu.Unlock()
	require.True(t, present)
	require.NoError(t, controller.ReplaceSelectors(t.Context(), 1, nil, true))
	require.Equal(t, before[1].CounterEpoch, controller.Status()[1].CounterEpoch)
	detached := controller.Status()
	detached[0].CounterEpoch = "mutated"
	detached[0].CountersSaturated = false
	require.Equal(t, before[0].CounterEpoch, controller.Status()[0].CounterEpoch)
	require.True(t, controller.Status()[0].CountersSaturated)
	require.NoError(t, controller.EndOwner(t.Context(), 1, owner))
	require.Zero(t, controller.Status()[1].Owners)
	var absent *Controller
	require.Nil(t, absent.Status())
	var literal Controller
	require.Nil(t, literal.Status())
	disabled, err := NewController(t.Context(), DefaultConfig(), nil)
	require.NoError(t, err)
	require.Empty(t, disabled.Status()[0].CounterEpoch)
	require.False(t, disabled.Status()[0].CountersSaturated)
	fresh, _ := testController(t, nil)
	require.NotEqual(t, before[0].CounterEpoch, fresh.Status()[0].CounterEpoch)
	require.NoError(t, fresh.Close(t.Context()))
}

func TestControllerCountersSnapshotRemainsAvailableDuringBackendWork(t *testing.T) {
	config := DefaultConfig()
	config.Enabled = true
	backend := &blockingBackend{fakeBackend: newFake(), entered: make(chan struct{}), release: make(chan struct{})}
	controller, err := NewController(t.Context(), config, backend)
	require.NoError(t, err)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(backend.release) }) }
	t.Cleanup(func() {
		release()
		backend.block.Store(false)
		require.NoError(t, controller.Close(context.Background()))
	})
	epoch := controller.Status()[0].CounterEpoch
	backend.block.Store(true)
	done := make(chan error, 1)
	go func() { done <- controller.Reconcile(context.Background(), 0) }()
	<-backend.entered
	read := make(chan []ScopeStatus, 1)
	go func() { read <- controller.Status() }()
	select {
	case snapshot := <-read:
		require.Equal(t, epoch, snapshot[0].CounterEpoch)
		require.False(t, snapshot[0].CountersSaturated)
		require.Equal(t, StateRecovery, snapshot[0].State)
	case <-time.After(time.Second):
		release()
		<-done
		t.Fatal("snapshot blocked behind backend")
	}
	release()
	require.NoError(t, <-done)
	require.Equal(t, epoch, controller.Status()[0].CounterEpoch)
}
