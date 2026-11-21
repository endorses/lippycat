//go:build li

package li

import (
	"bytes"
	"encoding/json"
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func processingCounterField(m *Manager, name string) *atomic.Uint64 {
	switch name {
	case "processed":
		return &m.stats.packetsProcessed
	case "matched":
		return &m.stats.packetsMatched
	case "lookup errors":
		return &m.stats.matchErrors
	case "unsupported combinations":
		return &m.stats.rejectedCombinations
	case "stale RADIUS references":
		return &m.stats.radiusStaleReferences
	default:
		panic("unknown processing counter")
	}
}

func processingCounterValue(s ManagerStats, name string) uint64 {
	switch name {
	case "processed":
		return s.PacketsProcessed
	case "matched":
		return s.PacketsMatched
	case "lookup errors":
		return s.MatchErrors
	case "unsupported combinations":
		return s.RejectedCombinations
	case "stale RADIUS references":
		return s.RADIUSStaleReferences
	default:
		panic("unknown processing counter")
	}
}

func processingGenericTask(t *testing.T, m *Manager) (uuid.UUID, []string) {
	t.Helper()
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, m.CreateDestination(&Destination{DID: did, Address: "mdf.invalid", Port: 8443, X2Enabled: true, X3Enabled: true}))
	require.NoError(t, m.ActivateTask(&InterceptTask{XID: xid, Targets: []TargetIdentity{{Type: TargetTypeSIPURI, Value: "sip:synthetic@example.invalid"}}, DestinationIDs: []uuid.UUID{did}, DeliveryType: DeliveryX2andX3}))
	return xid, m.filters.GetFiltersForXID(xid)
}

func TestManagerProcessingCountersActualBoundariesAtMaximum(t *testing.T) {
	for _, name := range []string{"processed", "matched", "lookup errors", "unsupported combinations", "stale RADIUS references"} {
		t.Run(name, func(t *testing.T) {
			m := NewManager(ManagerConfig{Enabled: true}, nil)
			var attempt func()
			var validAfterCap func()
			var delivered int
			switch name {
			case "processed":
				attempt = func() { m.ProcessPacket(&types.PacketDisplay{}, []string{"non-LI-filter"}) }
			case "matched":
				_, filters := processingGenericTask(t, m)
				attempt = func() { m.ProcessPacket(&types.PacketDisplay{}, filters) }
			case "lookup errors":
				// Install a real filter correlation without a registry entry, the
				// same boundary observed when a looked-up task has disappeared.
				// No production callback or test hook is added to force scheduling.
				filters, err := m.filters.CreateFiltersForTask(&InterceptTask{XID: uuid.New(), Targets: []TargetIdentity{{Type: TargetTypeSIPURI, Value: "sip:stale@example.invalid"}}})
				require.NoError(t, err)
				attempt = func() { m.ProcessPacket(&types.PacketDisplay{}, filters) }
			case "unsupported combinations":
				attempt = func() {
					err := m.ActivateTask(&InterceptTask{XID: uuid.New(), Targets: []TargetIdentity{{Type: TargetTypeIPv4Address, Value: "192.0.2.1"}}, DestinationIDs: []uuid.UUID{uuid.New()}, DeliveryType: DeliveryX2Only})
					require.ErrorIs(t, err, ErrUnsupportedDeliveryCombination)
				}
			case "stale RADIUS references":
				m.Stop()
				var requestTask uuid.UUID
				rm, request, _, did := radiusAdmissionFixture(t)
				m = rm
				current := activateRadiusAdmissionTask(t, m, request, did)
				requestTask = current.XID
				stale := request.Clone()
				stale.Direct[0].TaskGeneration++
				attempt = func() {
					m.ProcessPacketWithProvenance(radiusAdmissionDisplay(stale), PacketFilterProvenance{RADIUS: stale, RADIUSTrusted: true})
				}
				validAfterCap = func() {
					m.ProcessPacketWithProvenance(radiusAdmissionDisplay(request), PacketFilterProvenance{RADIUS: request, RADIUSTrusted: true})
					require.Equal(t, 1, delivered)
					current, err := m.GetTaskDetails(requestTask)
					require.NoError(t, err)
					admission, ok := m.AcquireTaskAdmission(current.XID, current.ActivationGeneration)
					require.True(t, ok)
					admission.Release()
				}
			}
			t.Cleanup(m.Stop)
			m.SetPacketProcessor(func(*InterceptTask, *types.PacketDisplay) { delivered++ })
			before := m.Stats()
			require.NotEmpty(t, before.ProcessingCounterEpoch)
			require.Zero(t, processingCounterValue(before, name))
			field := processingCounterField(m, name)
			m.processingDiagnostics.mu.Lock()
			field.Store(math.MaxUint64 - 1)
			m.processingDiagnostics.mu.Unlock()
			for n := 0; n < 2; n++ {
				attempt()
				s := m.Stats()
				require.Equal(t, uint64(math.MaxUint64), processingCounterValue(s, name))
				require.Equal(t, n == 1, s.ProcessingCountersSaturated)
				require.Equal(t, before.ProcessingCounterEpoch, s.ProcessingCounterEpoch)
				m.processingDiagnostics.addAtomic(field, 0)
				require.Equal(t, s, m.Stats(), "zero additions and passive snapshots cannot alter the owner")
			}
			if name == "matched" {
				require.Equal(t, 2, delivered)
			} else {
				require.Zero(t, delivered)
			}
			if validAfterCap == nil {
				_, filters := processingGenericTask(t, m)
				validAfterCap = func() {
					old := delivered
					m.ProcessPacket(&types.PacketDisplay{}, filters)
					require.Equal(t, old+1, delivered, "saturated diagnostics cannot suppress a current generic task")
				}
			}
			validAfterCap()
			s := m.Stats()
			require.Equal(t, before.InheritedCounterEpoch, s.InheritedCounterEpoch)
			require.Equal(t, before.Definitions.CounterEpoch, s.Definitions.CounterEpoch)
			require.Equal(t, before.StartupSync.CounterEpoch, s.StartupSync.CounterEpoch)
			require.Equal(t, before.SnapshotSync.CounterEpoch, s.SnapshotSync.CounterEpoch)
			require.False(t, s.InheritedCountersSaturated)
			require.False(t, s.Definitions.CountersSaturated)
			require.False(t, s.StartupSync.CountersSaturated)
			require.False(t, s.SnapshotSync.CountersSaturated)
			require.Zero(t, s.X2EventsSent)
			require.Zero(t, s.X3EventsSent)
		})
	}
}

func TestManagerProcessingCountersGenericAndRADIUSUnitsAndInvalidControls(t *testing.T) {
	m := NewManager(ManagerConfig{Enabled: true}, nil)
	t.Cleanup(m.Stop)
	_, first := processingGenericTask(t, m)
	_, second := processingGenericTask(t, m)
	filters := append(append(first, first...), second...)
	delivered := 0
	m.SetPacketProcessor(func(*InterceptTask, *types.PacketDisplay) { delivered++ })
	m.ProcessPacket(&types.PacketDisplay{}, filters)
	require.Equal(t, 2, delivered)
	require.EqualValues(t, 1, m.Stats().PacketsProcessed)
	require.EqualValues(t, 1, m.Stats().PacketsMatched, "generic multi-task input counts matched once")
	before := m.Stats()
	m.ProcessPacket(nil, filters)
	m.ProcessPacket(&types.PacketDisplay{}, nil)
	require.Equal(t, before, m.Stats())
	m.ProcessPacket(&types.PacketDisplay{}, []string{"non-LI-filter"})
	require.EqualValues(t, 2, m.Stats().PacketsProcessed)
	require.EqualValues(t, 1, m.Stats().PacketsMatched)
	require.Equal(t, 2, delivered)

	rm, request, _, did := radiusAdmissionFixture(t)
	t.Cleanup(rm.Stop)
	activateRadiusAdmissionTask(t, rm, request, did)
	activateRadiusAdmissionTask(t, rm, request, did)
	request.Direct = append(request.Direct, request.Direct[0])
	delivered = 0
	rm.SetPacketProcessor(func(*InterceptTask, *types.PacketDisplay) { delivered++ })
	rm.ProcessPacketWithProvenance(radiusAdmissionDisplay(request), PacketFilterProvenance{RADIUS: request, RADIUSTrusted: true})
	require.Equal(t, 2, delivered)
	require.EqualValues(t, 1, rm.Stats().PacketsProcessed)
	require.EqualValues(t, 2, rm.Stats().PacketsMatched, "RADIUS counts each distinct admitted task, not duplicate references")
	before = rm.Stats()
	malformed := request.Clone()
	malformed.Direct[0].Criteria = nil
	for _, p := range []PacketFilterProvenance{{RADIUS: request}, {RADIUS: malformed, RADIUSTrusted: true}} {
		rm.ProcessPacketWithProvenance(radiusAdmissionDisplay(request), p)
	}
	badBytes := *radiusAdmissionDisplay(request)
	badBytes.RawData = []byte("unrelated")
	rm.ProcessPacketWithProvenance(&badBytes, PacketFilterProvenance{RADIUS: request, RADIUSTrusted: true})
	require.Equal(t, before, rm.Stats(), "invalid/untrusted RADIUS input must not become an observation")
	noMatch := request.Clone()
	noMatch.Direct = nil
	rm.ProcessPacketWithProvenance(radiusAdmissionDisplay(noMatch), PacketFilterProvenance{RADIUS: noMatch, RADIUSTrusted: true})
	require.EqualValues(t, 2, rm.Stats().PacketsProcessed)
	require.EqualValues(t, 2, rm.Stats().PacketsMatched)
	require.Equal(t, 2, delivered)

	for _, slot := range []*atomic.Uint64{&rm.stats.packetsProcessed, &rm.stats.packetsMatched, &rm.stats.matchErrors, &rm.stats.rejectedCombinations, &rm.stats.radiusStaleReferences} {
		rm.processingDiagnostics.addAtomic(slot, math.MaxUint64)
	}
	rm.ProcessPacketWithProvenance(radiusAdmissionDisplay(request), PacketFilterProvenance{RADIUS: request, RADIUSTrusted: true})
	require.Equal(t, 4, delivered, "multiple current RADIUS tasks remain admissible at the diagnostic cap")
	require.True(t, rm.Stats().ProcessingCountersSaturated)
	afterCap := rm.Stats()
	rm.ProcessPacketWithProvenance(radiusAdmissionDisplay(request), PacketFilterProvenance{RADIUS: malformed, RADIUSTrusted: true})
	rm.ProcessPacketWithProvenance(radiusAdmissionDisplay(request), PacketFilterProvenance{RADIUS: request})
	require.Equal(t, afterCap, rm.Stats(), "saturation must not widen admission of invalid or untrusted observations")
}

func TestManagerProcessingCountersLifetimeConcurrentSnapshotsAndDormantSent(t *testing.T) {
	var absent *Manager
	require.Equal(t, ManagerStats{}, absent.Stats())
	literal := &Manager{}
	require.Empty(t, literal.Stats().ProcessingCounterEpoch)
	m := NewManager(ManagerConfig{Enabled: true}, nil)
	t.Cleanup(m.Stop)
	require.NoError(t, m.Start())
	before := m.Stats()
	require.NotEmpty(t, before.ProcessingCounterEpoch)
	require.NotEqual(t, before.ProcessingCounterEpoch, before.InheritedCounterEpoch)
	require.NotEqual(t, before.ProcessingCounterEpoch, before.StartupSync.CounterEpoch)
	require.NotEqual(t, before.ProcessingCounterEpoch, before.SnapshotSync.CounterEpoch)
	require.NotEqual(t, before.ProcessingCounterEpoch, before.Definitions.CounterEpoch)
	m.processingDiagnostics.addAtomic(&m.stats.packetsProcessed, math.MaxUint64)
	require.False(t, m.Stats().ProcessingCountersSaturated)
	m.ProcessPacket(&types.PacketDisplay{}, []string{"non-LI-filter"})
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			for range 50 {
				m.ProcessPacket(&types.PacketDisplay{}, []string{"non-LI-filter"})
				s := m.Stats()
				if s.PacketsProcessed != math.MaxUint64 || !s.ProcessingCountersSaturated || s.ProcessingCounterEpoch != before.ProcessingCounterEpoch || s.PacketsMatched != 0 || s.MatchErrors != 0 {
					t.Error("incoherent processing snapshot")
				}
			}
		})
	}
	workers.Wait()
	processing := m.processingCounterSnapshot()
	xid, _ := processingGenericTask(t, m)
	require.NoError(t, m.DeactivateTask(xid))
	m.snapshotMu.Lock()
	m.publishSnapshotStatus(newADMFSnapshot(), "periodic")
	m.snapshotMu.Unlock()
	require.Equal(t, processing, m.processingCounterSnapshot(), "task/filter retirement and reconciliation publication retain the processing owner")
	// Dormant fields are legacy compatibility values, not a claim of sent zero
	// or a contributor to this group's overflow marker.
	m.stats.x2EventsSent.Store(math.MaxUint64)
	m.stats.x3EventsSent.Store(23)
	s := m.Stats()
	require.Equal(t, uint64(math.MaxUint64), s.X2EventsSent)
	require.EqualValues(t, 23, s.X3EventsSent)
	s.ProcessingCounterEpoch = "copy"
	s.PacketsProcessed = 0
	require.Equal(t, before.ProcessingCounterEpoch, m.Stats().ProcessingCounterEpoch)
	require.Equal(t, uint64(math.MaxUint64), m.Stats().PacketsProcessed)
	final := m.Stats()
	m.Stop()
	require.Equal(t, final, m.Stats())
	fresh := NewManager(ManagerConfig{Enabled: true}, nil)
	t.Cleanup(fresh.Stop)
	require.NotEqual(t, final.ProcessingCounterEpoch, fresh.Stats().ProcessingCounterEpoch)
	require.Zero(t, fresh.Stats().PacketsProcessed)
	require.False(t, fresh.Stats().ProcessingCountersSaturated)
}

func TestManagerProcessingCountersStopLogUsesOneQualifiedSnapshot(t *testing.T) {
	m := NewManager(ManagerConfig{Enabled: true}, nil)
	t.Cleanup(m.Stop)
	m.ProcessPacket(&types.PacketDisplay{}, []string{"non-LI-filter"})
	m.processingDiagnostics.addAtomic(&m.stats.radiusStaleReferences, math.MaxUint64)
	m.processingDiagnostics.addAtomic(&m.stats.radiusStaleReferences, 1)
	before := m.Stats()
	var buffer bytes.Buffer
	wasDisabled := logger.IsDisabled()
	logger.UseFile(&buffer)
	t.Cleanup(func() {
		if wasDisabled {
			logger.Disable()
		} else {
			logger.UseStderr()
		}
	})
	m.Stop()
	var record map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(buffer.Bytes()), &record))
	require.JSONEq(t, `"LI Manager stopped"`, string(record["msg"]))
	require.JSONEq(t, `1`, string(record["counter_version"]))
	require.JSONEq(t, `true`, string(record["counters_saturated"]))
	var epoch string
	require.NoError(t, json.Unmarshal(record["counter_epoch"], &epoch))
	require.Equal(t, before.ProcessingCounterEpoch, epoch)
	require.Equal(t, "18446744073709551615", string(record["radius_stale_references"]))
	require.Equal(t, "1", string(record["packets_processed"]))
	require.Equal(t, "0", string(record["packets_matched"]))
	require.Equal(t, before, m.Stats())
}
