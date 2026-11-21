package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func liManagerCounterResponse() *management.StatusResponse {
	r := liOwnerCounterResponse()
	m := func(epoch string) *management.DiagnosticCounterMetadata {
		return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch}
	}
	s := r.ProcessorStats
	s.LiEncoding.InheritedCounters = m("inherited")
	s.LiEncoding.InheritedProvenanceRejected = 0
	s.LiStartupSync = &management.LIStartupSyncStats{DiagnosticCounters: m("startup"), State: "retryable_failure", LastFailure: "ADMF synchronization request or state application failed", LastAttempt: "2026-11-21T10:00:00Z", RecoveredAt: "2026-11-21T10:01:00Z"}
	s.LiReconciliation = &management.LIReconciliationStats{DiagnosticCounters: m("reconciliation"), Source: "periodic", State: "partial", LastAttempt: "2026-11-21T11:00:00Z", TaskFailures: 33, DestinationFailures: 2, TotalFailures: 35, FailuresTruncated: 3, TaskOrphanRemovalSuppressed: true, DestinationOrphanRemovalSuppressed: true}
	for i := range 32 {
		s.LiReconciliation.Failures = append(s.LiReconciliation.Failures, &management.LIReconciliationFailure{Kind: "task", Category: "conversion_failed", EntryIndex: int32(i), Uuid: "00000000-0000-0000-0000-000000000001"})
	}
	s.LiDefinitions = &management.LIDefinitionStats{DiagnosticCounters: m("definitions"), Incomplete: 3, PullOnly: 5, Conflicts: 7, UnknownWindows: 11, OpenEnded: 13}
	r.Hunters = []*management.ConnectedHunter{{HunterId: "edge", SourceStatsReported: proto.Bool(false), Stats: &management.HunterStats{CounterEpoch: "source", CountersSaturated: proto.Bool(false), PacketsCaptured: 17}}}
	return r
}

func liManagerMetadataSlots(s *management.ProcessorStats) []**management.DiagnosticCounterMetadata {
	return []**management.DiagnosticCounterMetadata{&s.LiEncoding.InheritedCounters, &s.LiStartupSync.DiagnosticCounters, &s.LiReconciliation.DiagnosticCounters, &s.LiDefinitions.DiagnosticCounters}
}

func TestLIManagerCountersJSONIndependentQualification(t *testing.T) {
	for owner, name := range []string{"inherited", "startup", "reconciliation", "definitions"} {
		for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "overflow"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				r := liManagerCounterResponse()
				s := r.ProcessorStats
				slot := liManagerMetadataSlots(s)[owner]
				switch state {
				case "absent":
					*slot = nil
				case "empty":
					*slot = &management.DiagnosticCounterMetadata{}
				case "empty epoch":
					(*slot).CounterEpoch = ""
				case "future":
					(*slot).Version, (*slot).CountersSaturated = 99, true
				case "overflow":
					(*slot).CountersSaturated = true
				}
				if state == "exact maximum" || state == "overflow" {
					s.LiEncoding.InheritedProvenanceRejected = math.MaxUint64
					s.LiStartupSync.Attempts = math.MaxUint64
					s.LiReconciliation.Attempts, s.LiReconciliation.WarningsSuppressed = math.MaxUint64, math.MaxUint64
					s.LiDefinitions.Repairs = math.MaxUint64
				}
				for _, pretty := range []bool{false, true} {
					body, err := StatusResponseToJSON(r, pretty)
					require.NoError(t, err)
					var got StatusJSON
					require.NoError(t, json.Unmarshal(body, &got))
					require.True(t, proto.Equal(s.LiEncoding, got.LIEncoding))
					require.True(t, proto.Equal(s.LiStartupSync, got.LIStartupSync))
					require.True(t, proto.Equal(s.LiReconciliation, got.LIReconciliation))
					require.True(t, proto.Equal(s.LiDefinitions, got.LIDefinitions))
					require.True(t, proto.Equal(s.LiIriPolicy, got.LIIRIPolicy))
					require.True(t, proto.Equal(s.LiDelivery, got.LIDelivery))
					copy := &management.ProcessorStats{LiEncoding: got.LIEncoding, LiStartupSync: got.LIStartupSync, LiReconciliation: got.LIReconciliation, LiDefinitions: got.LIDefinitions}
					for i, m := range liManagerMetadataSlots(copy) {
						require.Equal(t, i != owner || state == "zero" || state == "exact maximum" || state == "overflow", processorcount.ValidMetadata(*m))
						require.Equal(t, i == owner && (state == "overflow" || state == "future"), (*m).GetCountersSaturated())
					}
					require.Len(t, got.LIReconciliation.Failures, 32)
					require.EqualValues(t, 35, got.LIReconciliation.TotalFailures)
					require.EqualValues(t, 3, got.LIReconciliation.FailuresTruncated)
					require.EqualValues(t, 13, got.LIDefinitions.OpenEnded)
					require.Equal(t, "encoding", got.LIEncoding.DiagnosticCounters.CounterEpoch)
					require.Equal(t, "direction", got.LIEncoding.DirectionCounters.CounterEpoch)
					require.False(t, got.LIEncoding.DiagnosticCounters.CountersSaturated)
					require.False(t, got.LIEncoding.DirectionCounters.CountersSaturated)
				}
				require.Equal(t, "source", r.Hunters[0].Stats.CounterEpoch)
				require.False(t, r.Hunters[0].Stats.GetCountersSaturated())
				require.False(t, r.Hunters[0].GetSourceStatsReported())
			})
		}
	}
}

func TestLIManagerCountersCloneFutureUnknownBackingAndDetails(t *testing.T) {
	s := liManagerCounterResponse().ProcessorStats
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
	messages := func(s *management.ProcessorStats) []proto.Message {
		out := []proto.Message{s.LiEncoding, s.LiStartupSync, s.LiReconciliation, s.LiDefinitions}
		for _, slot := range liManagerMetadataSlots(s) {
			out = append(out, *slot)
		}
		for _, failure := range s.LiReconciliation.Failures {
			out = append(out, failure)
		}
		return out
	}
	for _, slot := range liManagerMetadataSlots(s) {
		(*slot).Version = 99
	}
	for _, m := range messages(s) {
		m.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
	}
	baseline := proto.Clone(s).(*management.ProcessorStats)
	copy := &management.ProcessorStats{LiEncoding: cloneLIEncodingStats(s.LiEncoding), LiStartupSync: cloneLIStartupSyncStats(s.LiStartupSync), LiReconciliation: cloneLIReconciliationStats(s.LiReconciliation), LiDefinitions: cloneLIDefinitionStats(s.LiDefinitions)}
	for _, m := range messages(s) {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
	}
	for _, slot := range liManagerMetadataSlots(s) {
		(*slot).CounterEpoch = "source mutation"
	}
	s.LiStartupSync.State = "changed"
	s.LiReconciliation.Failures[0].Category = "changed"
	s.LiReconciliation.Failures = s.LiReconciliation.Failures[:1]
	s.LiDefinitions.Incomplete = 999
	for i, m := range []proto.Message{copy.LiEncoding, copy.LiStartupSync, copy.LiReconciliation, copy.LiDefinitions} {
		require.True(t, proto.Equal([]proto.Message{baseline.LiEncoding, baseline.LiStartupSync, baseline.LiReconciliation, baseline.LiDefinitions}[i], m))
	}
	after := proto.Clone(s)
	for _, m := range messages(copy) {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 11
	}
	copy.LiReconciliation.Failures[0].Uuid = "clone mutation"
	copy.LiDefinitions.DiagnosticCounters.CounterEpoch = "clone mutation"
	copy.LiStartupSync.DiagnosticCounters.CounterEpoch = "clone mutation"
	require.True(t, proto.Equal(after, s))
}

func TestLIManagerCountersJSONNilDoesNotFabricateOwners(t *testing.T) {
	for _, response := range []*management.StatusResponse{nil, {}, {ProcessorStats: &management.ProcessorStats{}}} {
		for _, pretty := range []bool{false, true} {
			body, err := StatusResponseToJSON(response, pretty)
			require.NoError(t, err)
			var result StatusJSON
			require.NoError(t, json.Unmarshal(body, &result))
			require.Nil(t, result.LIEncoding)
			require.Nil(t, result.LIStartupSync)
			require.Nil(t, result.LIReconciliation)
			require.Nil(t, result.LIDefinitions)
		}
	}
	require.Nil(t, cloneLIStartupSyncStats(nil))
	require.Nil(t, cloneLIReconciliationStats(nil))
	require.Nil(t, cloneLIDefinitionStats(nil))
}
