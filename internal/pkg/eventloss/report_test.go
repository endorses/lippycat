package eventloss

import (
	"bytes"
	"context"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func reportCarrier() *eventsv1.ProtocolEventBatch {
	return &eventsv1.ProtocolEventBatch{SourceNodeId: "source", ProducerSessionId: "session", BatchSequence: 3, SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, SourceNodeId: "source", ProducerSessionId: "session", Count: 1, EventSequenceRanges: []*eventsv1.SequenceRange{{First: 3, Last: 3}}}}}}
}

func TestLossReportEncodingPreservesIdentityAndRejectsPayload(t *testing.T) {
	carrier := reportCarrier()
	payload, digest, err := Encode(carrier)
	require.NoError(t, err)
	decoded, err := Decode(payload, digest[:])
	require.NoError(t, err)
	require.True(t, proto.Equal(carrier, decoded))
	_, err = Decode(append(bytes.Clone(payload), 0), digest[:])
	require.Error(t, err)
	changed := proto.Clone(carrier).(*eventsv1.ProtocolEventBatch)
	changed.Events = []*eventsv1.ProtocolEvent{{}}
	_, _, err = Encode(changed)
	require.ErrorContains(t, err, "loss-only")
	changed = proto.Clone(carrier).(*eventsv1.ProtocolEventBatch)
	changed.Stats.Losses[0].SourceNodeId = "other"
	_, _, err = Encode(changed)
	require.Error(t, err)
}

func TestLossReportSelectionExactVersions(t *testing.T) {
	require.NoError(t, ValidateSelection(0, nil))
	require.NoError(t, ValidateSelection(Version, bytes.Repeat([]byte{1}, GenerationBytes)))
	for _, tc := range []struct {
		version uint32
		token   []byte
	}{{0, []byte{1}}, {1, nil}, {1, make([]byte, 31)}, {2, make([]byte, 32)}} {
		require.Error(t, ValidateSelection(tc.version, tc.token))
	}
}

type reportTestClient struct {
	management.ManagementServiceClient
	receive func(*management.EventLossReportRequest) *management.EventLossReportReceipt
}

func (c reportTestClient) ReportEventLosses(_ context.Context, request *management.EventLossReportRequest, _ ...grpc.CallOption) (*management.EventLossReportReceipt, error) {
	return c.receive(request), nil
}

func TestLossReporterRejectsEveryMismatchedReceipt(t *testing.T) {
	for _, mutation := range []struct {
		name string
		edit func(*management.EventLossReportReceipt)
	}{
		{"valid", func(*management.EventLossReportReceipt) {}},
		{"version", func(r *management.EventLossReportReceipt) { r.Version = 2 }},
		{"source", func(r *management.EventLossReportReceipt) { r.SourceNodeId = "other" }},
		{"session", func(r *management.EventLossReportReceipt) { r.ProducerSessionId = "other" }},
		{"batch", func(r *management.EventLossReportReceipt) { r.BatchSequence++ }},
		{"digest", func(r *management.EventLossReportReceipt) { r.BatchSha256[0] ^= 1 }},
		{"generation", func(r *management.EventLossReportReceipt) { r.RegistrationGeneration[0] ^= 1 }},
		{"profile", func(r *management.EventLossReportReceipt) {
			r.IngressProfile = uint32(eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY)
		}},
		{"durability", func(r *management.EventLossReportReceipt) { r.Durable = false }},
		{"unknown", func(r *management.EventLossReportReceipt) { r.ProtoReflect().SetUnknown([]byte{0xa0, 6, 1}) }},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			client := reportTestClient{receive: func(request *management.EventLossReportRequest) *management.EventLossReportReceipt {
				batch, err := Decode(request.EncodedBatch, request.BatchSha256)
				require.NoError(t, err)
				require.True(t, proto.Equal(reportCarrier(), batch))
				r := &management.EventLossReportReceipt{Version: Version, SourceNodeId: request.SourceNodeId, ProducerSessionId: request.ProducerSessionId,
					BatchSequence: request.BatchSequence, BatchSha256: bytes.Clone(request.BatchSha256), RegistrationGeneration: bytes.Clone(request.RegistrationGeneration), IngressProfile: request.IngressProfile, Durable: true}
				mutation.edit(r)
				return r
			}}
			reporter := Reporter(client, "source", bytes.Repeat([]byte{1}, 32), uint32(eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE))
			err := reporter(t.Context(), reportCarrier())
			if mutation.name == "valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
