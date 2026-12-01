package pipeline

import (
	"errors"
	"testing"

	evidence "github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBorrowedLearnedCaptureEvidenceAdmissionIsAtomic(t *testing.T) {
	candidate := &evidence.LearnedCandidate{BindingId: "ordinary", Proof: &evidence.LearnedCandidate_ReferenceOnly{ReferenceOnly: true}}
	signed := &evidence.LearnedCandidate{BindingId: "media", Proof: &evidence.LearnedCandidate_LegacyMediaRule{LegacyMediaRule: []byte("signed rule")}}
	borrowed := &evidence.LearnedCaptureEvidence{Version: 1, Candidates: []*evidence.LearnedCandidate{candidate, signed}}
	wireBefore, err := proto.Marshal(borrowed)
	require.NoError(t, err)
	envelope := &PacketEnvelope{Data: []byte{1, 2, 3}}
	envelope.BorrowLearnedCaptureEvidence(borrowed)
	policy := NewBatchCapturePolicy([]byte("policy"))
	const metadataBytes = 5
	limit := uint64(len(wireBefore) + len(envelope.Data) + len(policy.encoded) + metadataBytes)
	pool := payloadbudget.New(limit)
	extra, err := pool.TryCredit(1)
	require.NoError(t, err)
	require.ErrorIs(t, envelope.ReserveForwardingPayloadAndMetadataWithPolicy(pool, metadataBytes, func() (*Metadata, error) {
		t.Fatal("an incomplete aggregate reservation cannot normalize metadata")
		return nil, nil
	}, policy), payloadbudget.ErrFull)
	require.Same(t, borrowed, envelope.LearnedCaptureEvidence)
	require.EqualValues(t, 1, pool.Snapshot().Bytes)
	extra.Close()

	buildFailed := errors.New("metadata encoding failed")
	require.ErrorIs(t, envelope.ReserveForwardingPayloadAndMetadataWithPolicy(pool, metadataBytes, func() (*Metadata, error) {
		require.Equal(t, limit, pool.Snapshot().Bytes)
		return nil, buildFailed
	}, policy), buildFailed)
	require.Same(t, borrowed, envelope.LearnedCaptureEvidence)
	require.Zero(t, pool.Snapshot().Bytes)

	policy = NewBatchCapturePolicy([]byte("policy"))
	require.NoError(t, envelope.ReserveForwardingPayloadAndMetadataWithPolicy(pool, metadataBytes, func() (*Metadata, error) {
		return &Metadata{Payload: []byte{7}}, nil
	}, policy))
	candidate.BindingId = "other"
	signed.GetLegacyMediaRule()[0] = 'x'
	borrowed.Candidates[0] = nil
	wireAfter, err := proto.Marshal(envelope.LearnedCaptureEvidence)
	require.NoError(t, err)
	require.Equal(t, wireBefore, wireAfter)

	batch := &PacketBatch{Packets: []*PacketEnvelope{envelope}}
	batch.TakeCapturePolicy(policy)
	envelope.ReleaseLocalSelection()
	require.Equal(t, limit, pool.Snapshot().Bytes, "sealing preserves queue ownership of the evidence")
	envelope.ClearLearnedCaptureEvidence()
	require.Nil(t, envelope.LearnedCaptureEvidence)
	require.Equal(t, limit-uint64(len(wireBefore)), pool.Snapshot().Bytes)
	batch.ReleaseForwardingPayload()
	batch.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}
