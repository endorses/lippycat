//go:build li

package li

import (
	"fmt"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestManagerDiagnosticStartupRealAttemptsAndRecovery(t *testing.T) {
	xid, did := uuid.New(), uuid.New()
	var recovered atomic.Bool
	server := newTestADMFServer(t, func(w http.ResponseWriter, r *http.Request) {
		if !recovered.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, err := fmt.Fprint(w, startupResponse(t, xid, did))
		require.NoError(t, err)
	})
	m := NewManager(ManagerConfig{Enabled: true, ADMFEndpoint: server.URL}, nil)
	t.Cleanup(m.Stop)
	epoch := m.StartupSyncStatus().CounterEpoch
	require.NotEmpty(t, epoch)
	require.Zero(t, m.StartupSyncStatus().Attempts)
	m.startupStatus.Store(&StartupSyncStatus{Attempts: math.MaxUint64 - 1})
	for n := 0; n < 2; n++ {
		require.True(t, m.attemptStartupSync())
		s := m.StartupSyncStatus()
		require.Equal(t, uint64(math.MaxUint64), s.Attempts)
		require.Equal(t, n == 1, s.CountersSaturated)
		require.Equal(t, epoch, s.CounterEpoch)
		require.Equal(t, StartupSyncRetryableFailure, s.State)
		require.False(t, s.LastAttempt.IsZero())
		require.NotEmpty(t, s.LastFailure)
	}
	require.Equal(t, uint64(math.MaxUint64), nextDiagnosticOrdinal(math.MaxUint64))
	recovered.Store(true)
	require.False(t, m.attemptStartupSync())
	s := m.StartupSyncStatus()
	require.Equal(t, StartupSyncSucceeded, s.State)
	require.True(t, s.CountersSaturated)
	require.False(t, s.RecoveredAt.IsZero())
	current, err := m.GetTaskDetails(xid)
	require.NoError(t, err)
	require.Equal(t, TaskStatusActive, current.Status)
	admission, ok := m.AcquireTaskAdmission(xid, current.ActivationGeneration)
	require.True(t, ok)
	admission.Release()
	require.False(t, m.Stats().SnapshotSync.CountersSaturated)
	require.False(t, m.Stats().Definitions.CountersSaturated)
	require.False(t, m.Stats().InheritedCountersSaturated)
	before := m.StartupSyncStatus()
	require.False(t, m.attemptStartupSync())
	require.Equal(t, before, m.StartupSyncStatus())
}

func TestManagerDiagnosticReconciliationCountersAndPublicationSentinel(t *testing.T) {
	for _, field := range []string{"attempts", "warnings"} {
		t.Run(field, func(t *testing.T) {
			m := NewManager(ManagerConfig{Enabled: true}, nil)
			t.Cleanup(m.Stop)
			epoch := m.SnapshotSyncStatus().CounterEpoch
			require.NotEmpty(t, epoch)
			fail := func() {
				s := newADMFSnapshot()
				s.fail("task", "bad_entry", 0, uuid.Nil)
				s.status.TaskOrphanRemovalSuppressed = true
				m.snapshotMu.Lock()
				m.publishSnapshotStatus(s, "periodic")
				m.snapshotMu.Unlock()
			}
			fail()
			seed := m.SnapshotSyncStatus()
			if field == "attempts" {
				seed.Attempts = math.MaxUint64 - 1
			} else {
				seed.WarningsSuppressed = math.MaxUint64 - 1
				seed.Attempts = 0
			}
			m.snapshotStatus.Store(&seed)
			for n := 0; n < 2; n++ {
				fail()
				s := m.SnapshotSyncStatus()
				count := s.Attempts
				if field == "warnings" {
					count = s.WarningsSuppressed
				}
				require.Equal(t, uint64(math.MaxUint64), count)
				require.Equal(t, n == 1, s.CountersSaturated)
				require.Equal(t, epoch, s.CounterEpoch)
				require.EqualValues(t, 1, s.TaskFailures)
				require.EqualValues(t, 1, s.TotalFailures)
				require.Zero(t, s.FailuresTruncated)
				require.Len(t, s.Failures, 1)
				require.True(t, s.TaskOrphanRemovalSuppressed)
			}
			// A prior immutable publication, rather than a diagnostic count, is the
			// duplicate-warning sentinel even when its seeded public attempt is zero.
			if field == "warnings" {
				require.Equal(t, uint64(math.MaxUint64), m.SnapshotSyncStatus().WarningsSuppressed)
			}
			m.snapshotMu.Lock()
			m.publishSnapshotStatus(newADMFSnapshot(), "startup")
			m.snapshotMu.Unlock()
			s := m.SnapshotSyncStatus()
			require.True(t, s.CountersSaturated)
			require.Equal(t, "complete", s.State)
			require.Empty(t, s.Failures)
			require.Zero(t, s.TotalFailures)
			require.False(t, s.TaskOrphanRemovalSuppressed)
			require.False(t, m.Stats().StartupSync.CountersSaturated)
			require.False(t, m.Stats().Definitions.CountersSaturated)
		})
	}
}

func TestManagerDiagnosticRepairsActualPullAndPush(t *testing.T) {
	for _, kind := range []string{"pull", "push"} {
		t.Run(kind, func(t *testing.T) {
			m := NewManager(ManagerConfig{Enabled: true}, nil)
			t.Cleanup(m.Stop)
			did := uuid.New()
			require.NoError(t, m.CreateDestination(&Destination{DID: did, Address: "127.0.0.1", Port: 8443}))
			m.definitionRepairs.Store(math.MaxUint64 - 1)
			epoch := m.Stats().Definitions.CounterEpoch
			for n := 0; n < 2; n++ {
				xid := uuid.New()
				if kind == "pull" {
					applyConvergence(t, m, convergenceDetails(xid, did, false))
					applyConvergence(t, m, convergenceDetails(xid, did, true))
				} else {
					applyConvergence(t, m, convergenceDetails(xid, did, true))
					task, err := m.GetTaskDetails(xid)
					require.NoError(t, err)
					task.Definition = authoritativeDefinition(task)
					require.NoError(t, m.ActivateTask(task))
				}
				s := m.Stats().Definitions
				require.Equal(t, uint64(math.MaxUint64), s.Repairs)
				require.Equal(t, n == 1, s.CountersSaturated)
				require.Equal(t, epoch, s.CounterEpoch)
				require.Zero(t, s.Incomplete)
				require.Zero(t, s.Conflicts)
				require.Zero(t, s.UnknownWindows)
				task, err := m.GetTaskDetails(xid)
				require.NoError(t, err)
				require.Equal(t, TaskStatusActive, task.Status)
				admission, ok := m.AcquireTaskAdmission(xid, task.ActivationGeneration)
				require.True(t, ok)
				admission.Release()
			}
			m.definitionDiagnostics.addAtomic(&m.definitionRepairs, 0)
			require.True(t, m.Stats().Definitions.CountersSaturated)
			require.False(t, m.Stats().InheritedCountersSaturated)
			require.False(t, m.StartupSyncStatus().CountersSaturated)
		})
	}
}

func TestManagerDiagnosticInheritedBoundaryAndValidAuthorityAfterCap(t *testing.T) {
	m, xid, filter, _, direct := phase4BoundaryManager(t)
	t.Cleanup(m.Stop)
	m.stats.inheritedProvenanceRejected.Store(math.MaxUint64 - 1)
	epoch := m.Stats().InheritedCounterEpoch
	for n := 0; n < 2; n++ {
		got := m.validatedFilterIDs(phase4RTP("current"), PacketFilterProvenance{DirectFilterIDs: []string{direct}, InheritedFilterIDs: []string{filter}, AuthoritativeCallID: "current", InheritedFromCallID: "old"})
		require.Equal(t, []string{direct}, got)
		s := m.Stats()
		require.Equal(t, uint64(math.MaxUint64), s.InheritedProvenanceRejected)
		require.Equal(t, n == 1, s.InheritedCountersSaturated)
		require.Equal(t, epoch, s.InheritedCounterEpoch)
	}
	var delivered uuid.UUID
	m.SetPacketProcessor(func(task *InterceptTask, _ *types.PacketDisplay) { delivered = task.XID })
	m.ProcessPacketWithProvenance(phase4RTP("current"), PacketFilterProvenance{InheritedFilterIDs: []string{filter}, AuthoritativeCallID: "current", InheritedFromCallID: "current"})
	require.Equal(t, xid, delivered)
	require.Equal(t, uint64(math.MaxUint64), m.Stats().InheritedProvenanceRejected)
	require.False(t, m.Stats().Definitions.CountersSaturated)
}

func TestManagerDiagnosticOwnerLifetimePassiveAndConcurrent(t *testing.T) {
	var absent *Manager
	require.Equal(t, ManagerStats{}, absent.Stats())
	require.Empty(t, absent.StartupSyncStatus().CounterEpoch)
	require.Empty(t, absent.SnapshotSyncStatus().CounterEpoch)
	literal := &Manager{}
	require.Empty(t, literal.Stats().InheritedCounterEpoch)
	require.Empty(t, literal.Stats().Definitions.CounterEpoch)
	require.Empty(t, literal.StartupSyncStatus().CounterEpoch)
	require.Empty(t, literal.SnapshotSyncStatus().CounterEpoch)
	m, _, filter, _, _ := phase4BoundaryManager(t)
	t.Cleanup(m.Stop)
	before := m.Stats()
	epochs := []string{before.InheritedCounterEpoch, before.StartupSync.CounterEpoch, before.SnapshotSync.CounterEpoch, before.Definitions.CounterEpoch}
	seen := map[string]bool{}
	for _, epoch := range epochs {
		require.NotEmpty(t, epoch)
		require.False(t, seen[epoch])
		seen[epoch] = true
	}
	fresh := NewManager(ManagerConfig{Enabled: true}, nil)
	t.Cleanup(fresh.Stop)
	require.NotEqual(t, before.InheritedCounterEpoch, fresh.Stats().InheritedCounterEpoch)
	m.stats.inheritedProvenanceRejected.Store(math.MaxUint64)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				m.validatedFilterIDs(phase4RTP("current"), PacketFilterProvenance{InheritedFilterIDs: []string{filter}})
				s := m.Stats()
				if !s.InheritedCountersSaturated || s.InheritedProvenanceRejected != math.MaxUint64 || s.InheritedCounterEpoch != before.InheritedCounterEpoch {
					t.Error("incoherent inherited snapshot")
				}
			}
		})
	}
	wg.Wait()
	m.Stop()
	after := m.Stats()
	require.Equal(t, before.InheritedCounterEpoch, after.InheritedCounterEpoch)
	require.Equal(t, before.StartupSync.CounterEpoch, after.StartupSync.CounterEpoch)
	require.Equal(t, before.SnapshotSync.CounterEpoch, after.SnapshotSync.CounterEpoch)
	require.Equal(t, before.Definitions.CounterEpoch, after.Definitions.CounterEpoch)
	require.Zero(t, fresh.Stats().InheritedProvenanceRejected)
}

func TestManagerDiagnosticReconciliationCapPreservesOrphanAuthority(t *testing.T) {
	xid, orphan, did := uuid.New(), uuid.New(), uuid.New()
	server := newTestADMFServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, err := fmt.Fprint(w, startupResponse(t, xid, did))
		require.NoError(t, err)
	})
	m := NewManager(ManagerConfig{Enabled: true, ADMFEndpoint: server.URL, ReconcileOrphanPolls: 2}, nil)
	t.Cleanup(m.Stop)
	require.NoError(t, m.CreateDestination(&Destination{DID: did, Address: "127.0.0.1", Port: 8443}))
	snapshotTestTask(t, m, xid, did)
	snapshotTestTask(t, m, orphan, did)
	epoch := m.SnapshotSyncStatus().CounterEpoch
	m.snapshotStatus.Store(&SnapshotSyncStatus{Attempts: math.MaxUint64})
	for n := 0; n < 2; n++ {
		m.reconcileWithADMF()
		s := m.SnapshotSyncStatus()
		require.Equal(t, uint64(math.MaxUint64), s.Attempts)
		require.True(t, s.CountersSaturated)
		require.Equal(t, epoch, s.CounterEpoch)
		require.Zero(t, s.TotalFailures)
		require.False(t, s.TaskOrphanRemovalSuppressed)
		current, err := m.GetTaskDetails(xid)
		require.NoError(t, err)
		require.Equal(t, TaskStatusActive, current.Status)
		held, err := m.GetTaskDetails(orphan)
		require.NoError(t, err)
		if n == 0 {
			require.Equal(t, TaskStatusActive, held.Status)
		} else {
			require.Equal(t, TaskStatusDeactivated, held.Status)
		}
	}
}
