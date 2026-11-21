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

func liSourceCounterResponse() *management.StatusResponse {
	metadata := func(epoch string) *management.DiagnosticCounterMetadata {
		return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch}
	}
	return &management.StatusResponse{
		ProcessorStats: &management.ProcessorStats{
			LiEncoding: &management.LIEncodingStats{
				SourceCounters: metadata("native-run"), DiagnosticCounters: metadata("process"),
				DirectionCounters: metadata("resolver"), InheritedCounters: metadata("manager"),
				X2Encoded: 3, X3BufferedDiscarded: 5, DirectionResolvedMedia: 7, InheritedProvenanceRejected: 11,
			},
			LiIriPolicy: &management.LIIRIPolicyStats{DiagnosticCounters: metadata("policy"), Objects: 13, Suppressed: 17},
			LiDelivery:  &management.LIDeliveryStats{X2Journal: &management.LIJournalStats{DiagnosticCounters: metadata("journal"), Pending: 19}},
		},
		Hunters: []*management.ConnectedHunter{
			{HunterId: "native", Stats: &management.HunterStats{CounterEpoch: "native-run", CountersSaturated: proto.Bool(false), PacketsCaptured: 23}},
			{HunterId: "remote", Stats: &management.HunterStats{CounterEpoch: "remote-run", CountersSaturated: proto.Bool(false), PacketsCaptured: 29}},
		},
	}
}

func TestLISourceCountersJSONQualificationAndIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "overflow", "shared overflow"} {
		t.Run(state, func(t *testing.T) {
			r := liSourceCounterResponse()
			e := r.ProcessorStats.LiEncoding
			switch state {
			case "absent":
				e.SourceCounters = nil
			case "empty":
				e.SourceCounters = &management.DiagnosticCounterMetadata{}
			case "empty epoch":
				e.SourceCounters.CounterEpoch = ""
			case "future":
				e.SourceCounters.Version, e.SourceCounters.CountersSaturated = 99, true
			case "overflow", "shared overflow":
				e.SourceCounters.CountersSaturated = true
				r.Hunters[0].Stats.CountersSaturated = proto.Bool(true)
			}
			if state == "exact maximum" || state == "overflow" {
				e.RtpOwnershipUnresolved, e.RtpOwnershipAmbiguous, e.IdentityInheritanceSuppressed = math.MaxUint64, math.MaxUint64, math.MaxUint64
			}
			for _, pretty := range []bool{false, true} {
				body, err := StatusResponseToJSON(r, pretty)
				require.NoError(t, err)
				var got StatusJSON
				require.NoError(t, json.Unmarshal(body, &got))
				require.True(t, proto.Equal(e, got.LIEncoding))
				require.Equal(t, state == "zero" || state == "exact maximum" || state == "overflow" || state == "shared overflow", processorcount.ValidMetadata(got.LIEncoding.SourceCounters))
				require.Equal(t, state == "future" || state == "overflow" || state == "shared overflow", got.LIEncoding.GetSourceCounters().GetCountersSaturated())
				for _, m := range []*management.DiagnosticCounterMetadata{got.LIEncoding.DiagnosticCounters, got.LIEncoding.DirectionCounters, got.LIEncoding.InheritedCounters, got.LIIRIPolicy.DiagnosticCounters, got.LIDelivery.X2Journal.DiagnosticCounters} {
					require.True(t, processorcount.ValidMetadata(m))
					require.False(t, m.CountersSaturated)
				}
				require.Equal(t, "process", got.LIEncoding.DiagnosticCounters.CounterEpoch)
				require.Equal(t, "resolver", got.LIEncoding.DirectionCounters.CounterEpoch)
				require.Equal(t, "manager", got.LIEncoding.InheritedCounters.CounterEpoch)
				require.EqualValues(t, 3, got.LIEncoding.X2Encoded)
				require.EqualValues(t, 5, got.LIEncoding.X3BufferedDiscarded)
				require.EqualValues(t, 7, got.LIEncoding.DirectionResolvedMedia)
				require.EqualValues(t, 11, got.LIEncoding.InheritedProvenanceRejected)
				require.EqualValues(t, 13, got.LIIRIPolicy.Objects)
				require.EqualValues(t, 19, got.LIDelivery.X2Journal.Pending)
				// Hunter details have a separate JSON endpoint; neither projection
				// should combine or replace the native and remote owner lifetimes.
				hunterBody, err := HuntersToJSON(r.Hunters, pretty)
				require.NoError(t, err)
				var hunters []*HunterJSON
				require.NoError(t, json.Unmarshal(hunterBody, &hunters))
				require.Equal(t, "native-run", hunters[0].Stats.CounterEpoch)
				require.Equal(t, state == "overflow" || state == "shared overflow", *hunters[0].Stats.CountersSaturated)
				require.Equal(t, "remote-run", hunters[1].Stats.CounterEpoch)
				require.False(t, *hunters[1].Stats.CountersSaturated)
				require.EqualValues(t, 23, hunters[0].Stats.PacketsCaptured)
			}
		})
	}
	for _, r := range []*management.StatusResponse{nil, {}, {ProcessorStats: &management.ProcessorStats{}}} {
		for _, pretty := range []bool{false, true} {
			body, err := StatusResponseToJSON(r, pretty)
			require.NoError(t, err)
			require.NotContains(t, string(body), "li_encoding")
		}
	}
	require.Nil(t, cloneLIEncodingStats(nil))
}

func TestLISourceCountersCloneFutureMetadataAndUnknownBacking(t *testing.T) {
	e := liSourceCounterResponse().ProcessorStats.LiEncoding
	e.SourceCounters.Version = 99
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
	for _, m := range []proto.Message{e, e.SourceCounters, e.DiagnosticCounters, e.DirectionCounters, e.InheritedCounters} {
		m.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
	}
	baseline := proto.Clone(e)
	copy := cloneLIEncodingStats(e)
	require.True(t, proto.Equal(baseline, copy))
	for _, m := range []proto.Message{e, e.SourceCounters, e.DiagnosticCounters, e.DirectionCounters, e.InheritedCounters} {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
	}
	e.SourceCounters.CounterEpoch = "source mutation"
	e.RtpOwnershipUnresolved = 31
	require.True(t, proto.Equal(baseline, copy))
	after := proto.Clone(e)
	copy.SourceCounters.CounterEpoch = "clone mutation"
	copy.SourceCounters.CountersSaturated = true
	copy.IdentityInheritanceSuppressed = 37
	for _, m := range []proto.Message{copy, copy.SourceCounters, copy.DiagnosticCounters, copy.DirectionCounters, copy.InheritedCounters} {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 11
	}
	require.True(t, proto.Equal(after, e), "clone mutations must not alter source or its unknown wire backing")
}
