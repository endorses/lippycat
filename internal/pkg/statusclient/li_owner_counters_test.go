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

func liOwnerCounterResponse() *management.StatusResponse {
	metadata := func(epoch string) *management.DiagnosticCounterMetadata {
		return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch}
	}
	delivery := connectionCounterFixture()
	delivery.X2Journal.DiagnosticCounters = metadata("x2-journal")
	delivery.X3Journal.DiagnosticCounters = metadata("x3-journal")
	return &management.StatusResponse{ProcessorStats: &management.ProcessorStats{
		LiEncoding:  &management.LIEncodingStats{DiagnosticCounters: metadata("encoding"), DirectionCounters: metadata("direction"), RtpOwnershipUnresolved: 17, RtpOwnershipAmbiguous: 19, IdentityInheritanceSuppressed: 23, InheritedProvenanceRejected: 29},
		LiIriPolicy: &management.LIIRIPolicyStats{DiagnosticCounters: metadata("policy"), Objects: 3, Policies: 5, Rules: 7, ConfirmedObjects: 11},
		LiDelivery:  delivery,
	}}
}
func liOwnerMetadataSlots(response *management.StatusResponse) []**management.DiagnosticCounterMetadata {
	s := response.ProcessorStats
	return []**management.DiagnosticCounterMetadata{&s.LiEncoding.DiagnosticCounters, &s.LiEncoding.DirectionCounters, &s.LiIriPolicy.DiagnosticCounters, &s.LiDelivery.X2Journal.DiagnosticCounters, &s.LiDelivery.X3Journal.DiagnosticCounters}
}
func setLIOwnerCounts(response *management.StatusResponse, count uint64) {
	e := response.ProcessorStats.LiEncoding
	e.X2Encoded, e.X2Errors, e.X2Skipped, e.X3Encoded, e.X3Errors, e.X3Skipped, e.NoEncoder, e.X3FinalizedOrStaleSuppressed, e.X3BufferedDiscarded = count, count, count, count, count, count, count, count, count
	e.DirectionResolvedMedia, e.DirectionUnknownRtp = count, count
	p := response.ProcessorStats.LiIriPolicy
	p.Suppressed, p.EvaluationErrors = count, count
	for _, j := range []*management.LIJournalStats{response.ProcessorStats.LiDelivery.X2Journal, response.ProcessorStats.LiDelivery.X3Journal} {
		j.Rejected, j.Uncertain, j.Expired, j.Revoked = count, count, count, count
	}
}

func TestLIOwnerCountersJSONIndependentQualification(t *testing.T) {
	for owner, name := range []string{"encoding", "direction", "policy", "x2 journal", "x3 journal"} {
		for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "overflow"} {
			t.Run(name+"/"+state, func(t *testing.T) {
				response := liOwnerCounterResponse()
				slots := liOwnerMetadataSlots(response)
				slot := slots[owner]
				switch state {
				case "absent":
					*slot = nil
				case "empty":
					*slot = &management.DiagnosticCounterMetadata{}
				case "empty epoch":
					(*slot).CounterEpoch = ""
				case "future":
					(*slot).Version = 99
					(*slot).CountersSaturated = true
				case "overflow":
					(*slot).CountersSaturated = true
				}
				if state == "exact maximum" || state == "overflow" {
					setLIOwnerCounts(response, math.MaxUint64)
				}
				for _, pretty := range []bool{false, true} {
					body, err := StatusResponseToJSON(response, pretty)
					require.NoError(t, err)
					var result StatusJSON
					require.NoError(t, json.Unmarshal(body, &result))
					require.True(t, proto.Equal(response.ProcessorStats.LiEncoding, result.LIEncoding))
					require.True(t, proto.Equal(response.ProcessorStats.LiIriPolicy, result.LIIRIPolicy))
					require.True(t, proto.Equal(response.ProcessorStats.LiDelivery, result.LIDelivery))
					roundtrip := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiEncoding: result.LIEncoding, LiIriPolicy: result.LIIRIPolicy, LiDelivery: result.LIDelivery}}
					for i, got := range liOwnerMetadataSlots(roundtrip) {
						want := i != owner || state == "zero" || state == "exact maximum" || state == "overflow"
						require.Equal(t, want, processorcount.ValidMetadata(*got))
						require.Equal(t, i == owner && (state == "overflow" || state == "future"), (*got).GetCountersSaturated())
					}
					require.EqualValues(t, 3, result.LIIRIPolicy.Objects)
					require.EqualValues(t, 11, result.LIIRIPolicy.ConfirmedObjects)
					require.EqualValues(t, 17, result.LIEncoding.RtpOwnershipUnresolved)
					require.EqualValues(t, 29, result.LIEncoding.InheritedProvenanceRejected)
					require.EqualValues(t, 23, result.LIDelivery.X2Journal.Pending)
					require.EqualValues(t, 37, result.LIDelivery.X3Journal.Retained)
					require.True(t, processorcount.ValidMetadata(result.LIDelivery.DiagnosticCounters))
					require.False(t, result.LIDelivery.DiagnosticCounters.CountersSaturated)
					destination := result.LIDelivery.Destinations["known"]
					for _, m := range []*management.DiagnosticCounterMetadata{destination.DiagnosticCounters, destination.ConnectionCounters, destination.X2Keepalive.DiagnosticCounters, destination.X3Keepalive.DiagnosticCounters} {
						require.True(t, processorcount.ValidMetadata(m))
						require.False(t, m.CountersSaturated)
					}
				}
			})
		}
	}
}

func TestLIOwnerCountersJSONNilMessages(t *testing.T) {
	for _, response := range []*management.StatusResponse{nil, {}, {ProcessorStats: &management.ProcessorStats{}}} {
		for _, pretty := range []bool{false, true} {
			body, err := StatusResponseToJSON(response, pretty)
			require.NoError(t, err)
			for _, key := range []string{"li_encoding", "li_iri_policy", "li_delivery"} {
				require.NotContains(t, string(body), key)
			}
		}
	}
	require.Nil(t, cloneLIEncodingStats(nil))
	require.Nil(t, cloneLIIRIPolicyStats(nil))
}

func TestLIOwnerCountersCloneUnknownBackingAndDetachment(t *testing.T) {
	response := liOwnerCounterResponse()
	s := response.ProcessorStats
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
	messages := []proto.Message{s.LiEncoding, s.LiIriPolicy, s.LiDelivery, s.LiDelivery.X2Journal, s.LiDelivery.X3Journal, s.LiDelivery.X2Journal.Storage}
	for _, slot := range liOwnerMetadataSlots(response) {
		(*slot).Version = 99
		messages = append(messages, *slot)
	}
	for _, m := range messages {
		m.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
	}
	e, p, d := cloneLIEncodingStats(s.LiEncoding), cloneLIIRIPolicyStats(s.LiIriPolicy), cloneLIDeliveryStats(s.LiDelivery)
	before := proto.Clone(s)
	for _, m := range messages {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
	}
	for _, slot := range liOwnerMetadataSlots(response) {
		(*slot).CounterEpoch = "source mutation"
	}
	s.LiEncoding.X2Encoded = 19
	s.LiIriPolicy.Suppressed = 23
	s.LiDelivery.X2Journal.Pending = 29
	s.LiDelivery.X2Journal.Storage.State = "source mutation"
	s.LiDelivery.DroppedByReason["overflow"] = 31
	old := before.(*management.ProcessorStats)
	require.True(t, proto.Equal(old.LiEncoding, e))
	require.True(t, proto.Equal(old.LiIriPolicy, p))
	require.True(t, proto.Equal(old.LiDelivery, d))
	after := proto.Clone(s)
	e.DiagnosticCounters.CounterEpoch = "copy"
	e.DirectionCounters.ProtoReflect().GetUnknown()[len(unknown)-1] = 11
	p.DiagnosticCounters.CounterEpoch = "copy"
	d.X2Journal.DiagnosticCounters.CounterEpoch = "copy"
	d.X3Journal.DiagnosticCounters.CounterEpoch = "copy"
	d.X2Journal.Storage.State = "copy"
	delete(d.Destinations, "known")
	require.True(t, proto.Equal(after, s))
	require.False(t, processorcount.ValidMetadata(e.DiagnosticCounters))
	require.False(t, processorcount.ValidMetadata(p.DiagnosticCounters))
}
