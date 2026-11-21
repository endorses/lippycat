//go:build (processor || tap || all) && li

package processor

import (
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestLIManagerCounterSnapshotProjectionKeepsIndependentScope(t *testing.T) {
	stamp := time.Date(2030, 1, 2, 3, 4, 5, 6, time.FixedZone("offset", 3600))
	for saturatedOwner := -1; saturatedOwner < 4; saturatedOwner++ {
		m := li.ManagerStats{
			InheritedCounterEpoch: "inherited", InheritedCountersSaturated: saturatedOwner == 0, InheritedProvenanceRejected: math.MaxUint64,
			StartupSync: li.StartupSyncStatus{CounterEpoch: "startup", CountersSaturated: saturatedOwner == 1, Attempts: math.MaxUint64,
				State: li.StartupSyncRetryableFailure, LastFailure: "ADMF synchronization timed out", LastAttempt: stamp},
			SnapshotSync: li.SnapshotSyncStatus{CounterEpoch: "reconciliation", CountersSaturated: saturatedOwner == 2,
				Source: "periodic", State: "partial", Attempts: math.MaxUint64, WarningsSuppressed: math.MaxUint64, LastAttempt: stamp,
				TaskFailures: 3, DestinationFailures: 5, TotalFailures: 8, FailuresTruncated: 7, TaskOrphanRemovalSuppressed: true,
				Failures: []li.SnapshotFailure{{Kind: "task", Category: "application_failed", EntryIndex: 1, UUID: uuid.Nil.String()}}},
			Definitions: li.DefinitionStats{CounterEpoch: "repairs", CountersSaturated: saturatedOwner == 3, Repairs: math.MaxUint64,
				Incomplete: 11, PullOnly: 13, Conflicts: 17, UnknownWindows: 19, OpenEnded: 23},
		}
		dst := &management.ProcessorStats{}
		populateLIEncodingStatsSnapshot(dst, LIEncodingStats{CounterEpoch: "encoding", PolicyCounterEpoch: "policy", DirectionCounterEpoch: "direction", X2Encoded: 29}, m)
		// Mutate the source's nested backing after mapping, before wire encoding.
		m.SnapshotSync.Failures[0].Category = "source mutation"
		wire, err := proto.Marshal(&management.StatusResponse{ProcessorStats: dst})
		require.NoError(t, err)
		var response management.StatusResponse
		require.NoError(t, proto.Unmarshal(wire, &response))
		s := response.ProcessorStats
		for i, meta := range []*management.DiagnosticCounterMetadata{s.LiEncoding.InheritedCounters, s.LiStartupSync.DiagnosticCounters, s.LiReconciliation.DiagnosticCounters, s.LiDefinitions.DiagnosticCounters} {
			require.EqualValues(t, 1, meta.Version)
			require.Equal(t, []string{"inherited", "startup", "reconciliation", "repairs"}[i], meta.CounterEpoch)
			require.Equal(t, i == saturatedOwner, meta.CountersSaturated)
		}
		for _, meta := range []*management.DiagnosticCounterMetadata{s.LiEncoding.DiagnosticCounters, s.LiEncoding.DirectionCounters, s.LiIriPolicy.DiagnosticCounters} {
			require.False(t, meta.CountersSaturated)
		}
		require.EqualValues(t, uint64(math.MaxUint64), s.LiEncoding.InheritedProvenanceRejected)
		require.EqualValues(t, uint64(math.MaxUint64), s.LiStartupSync.Attempts)
		require.EqualValues(t, uint64(math.MaxUint64), s.LiReconciliation.Attempts)
		require.EqualValues(t, uint64(math.MaxUint64), s.LiReconciliation.WarningsSuppressed)
		require.EqualValues(t, uint64(math.MaxUint64), s.LiDefinitions.Repairs)
		require.Equal(t, "retryable_failure", s.LiStartupSync.State)
		require.Equal(t, "ADMF synchronization timed out", s.LiStartupSync.LastFailure)
		require.Equal(t, stamp.UTC().Format(time.RFC3339Nano), s.LiStartupSync.LastAttempt)
		require.Empty(t, s.LiStartupSync.RecoveredAt)
		require.EqualValues(t, 3, s.LiReconciliation.TaskFailures)
		require.EqualValues(t, 5, s.LiReconciliation.DestinationFailures)
		require.EqualValues(t, 8, s.LiReconciliation.TotalFailures)
		require.EqualValues(t, 7, s.LiReconciliation.FailuresTruncated)
		require.True(t, s.LiReconciliation.TaskOrphanRemovalSuppressed)
		require.Equal(t, "application_failed", s.LiReconciliation.Failures[0].Category)
		require.EqualValues(t, 11, s.LiDefinitions.Incomplete)
		require.EqualValues(t, 13, s.LiDefinitions.PullOnly)
		require.EqualValues(t, 17, s.LiDefinitions.Conflicts)
		require.EqualValues(t, 19, s.LiDefinitions.UnknownWindows)
		require.EqualValues(t, 23, s.LiDefinitions.OpenEnded)
		require.EqualValues(t, 29, s.LiEncoding.X2Encoded)
		require.Zero(t, s.LiEncoding.RtpOwnershipUnresolved)
	}
	// Untyped/literal observations never gain qualification just by mapping.
	dst := &management.ProcessorStats{}
	populateLIEncodingStatsSnapshot(dst, LIEncodingStats{}, li.ManagerStats{})
	require.Nil(t, dst.LiEncoding.InheritedCounters)
	require.Nil(t, dst.LiStartupSync.DiagnosticCounters)
	require.Nil(t, dst.LiReconciliation.DiagnosticCounters)
	require.Nil(t, dst.LiDefinitions.DiagnosticCounters)
}

func TestLIManagerCountersActualRepairAndProvenancePublication(t *testing.T) {
	m := li.NewManager(li.ManagerConfig{Enabled: true}, nil)
	t.Cleanup(m.Stop)
	p := &Processor{liManager: m}
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, m.CreateDestination(&li.Destination{DID: did, Address: "mdf.invalid", Port: 8443, X2Enabled: true, X3Enabled: true}))
	task := &li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{{Type: li.TargetTypeSIPURI, Value: "sip:synthetic@example.invalid"}},
		DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX2andX3,
		Definition: li.TaskDefinitionState{Source: li.DefinitionPull, Completeness: li.DefinitionCompleteness{Mediation: true, Start: true}}}
	require.NoError(t, m.ActivateTask(task))
	before, err := m.GetTaskDetails(xid)
	require.NoError(t, err)
	initial := &management.ProcessorStats{}
	p.populateLIEncodingStats(initial)
	require.EqualValues(t, 1, initial.LiDefinitions.Incomplete)
	require.EqualValues(t, 1, initial.LiDefinitions.PullOnly)
	require.Zero(t, initial.LiDefinitions.Repairs)
	push := *before
	push.Definition = li.TaskDefinitionState{}
	require.NoError(t, m.ActivateTask(&push))
	require.NoError(t, m.ActivateTask(&push), "identical full push is a pure retry")
	current, err := m.GetTaskDetails(xid)
	require.NoError(t, err)
	require.Equal(t, before.ActivationGeneration, current.ActivationGeneration)
	require.True(t, current.Definition.Completeness.Complete())
	var delivered int
	m.SetPacketProcessor(func(_ *li.InterceptTask, _ *types.PacketDisplay) { delivered++ })
	packet := &types.PacketDisplay{VoIPData: &types.VoIPMetadata{IsRTP: true, CallID: "current", SSRC: 7}}
	provenance := li.PacketFilterProvenance{InheritedFilterIDs: []string{"li-" + xid.String() + "-0"}, AuthoritativeCallID: "current", InheritedFromCallID: "foreign"}
	m.ProcessPacketWithProvenance(packet, provenance)
	require.Zero(t, delivered)
	provenance.InheritedFromCallID = "current"
	m.ProcessPacketWithProvenance(packet, provenance)
	require.Equal(t, 1, delivered, "same-call inherited identity remains authorized")
	dst := &management.ProcessorStats{}
	p.populateLIEncodingStats(dst)
	wire, err := proto.Marshal(&management.StatusResponse{ProcessorStats: dst})
	require.NoError(t, err)
	var response management.StatusResponse
	require.NoError(t, proto.Unmarshal(wire, &response))
	s := response.ProcessorStats
	require.EqualValues(t, 1, s.LiEncoding.InheritedProvenanceRejected)
	require.EqualValues(t, 1, s.LiDefinitions.Repairs)
	require.Zero(t, s.LiDefinitions.Incomplete)
	require.Zero(t, s.LiDefinitions.PullOnly)
	require.Equal(t, initial.LiDefinitions.DiagnosticCounters.CounterEpoch, s.LiDefinitions.DiagnosticCounters.CounterEpoch)
	epochs := map[string]bool{}
	for _, meta := range []*management.DiagnosticCounterMetadata{s.LiEncoding.InheritedCounters, s.LiStartupSync.DiagnosticCounters, s.LiReconciliation.DiagnosticCounters, s.LiDefinitions.DiagnosticCounters} {
		require.EqualValues(t, 1, meta.Version)
		require.NotEmpty(t, meta.CounterEpoch)
		require.False(t, meta.CountersSaturated)
		require.False(t, epochs[meta.CounterEpoch])
		epochs[meta.CounterEpoch] = true
	}
	require.Zero(t, s.LiStartupSync.Attempts)
	require.Zero(t, s.LiReconciliation.Attempts)
}
