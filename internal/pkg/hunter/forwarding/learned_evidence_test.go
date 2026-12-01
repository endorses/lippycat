//go:build hunter || all

package forwarding

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	evidence "github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func learnedPacket() *pipeline.PacketEnvelope {
	return &pipeline.PacketEnvelope{LearnedCaptureEvidence: &evidence.LearnedCaptureEvidence{Version: wire.EvidenceVersion, Candidates: []*evidence.LearnedCandidate{
		{BindingId: "diagnostic-binding", BindingRevision: 1, AdapterId: "diagnostic", ContextVersion: 1, SubjectId: "request", SubjectIncarnation: "request-1", AuthorityId: "processor", AuthorityGeneration: 1, AttributionContext: "diagnostic", Proof: &evidence.LearnedCandidate_ReferenceOnly{ReferenceOnly: true}},
		{BindingId: "media-binding", BindingRevision: 2, AdapterId: "voip", ContextVersion: 1, SubjectId: "selected-call", SubjectIncarnation: "call-1", AuthorityId: "processor", AuthorityGeneration: 1, AttributionContext: "media", Proof: &evidence.LearnedCandidate_LegacyMediaRule{LegacyMediaRule: []byte("original-signed-media-rule")}},
	}}}
}

func TestLearnedEvidenceRequiresAuthorityAtAdmissionAndSealingWithoutGlobalLease(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	accepted, checks := 0, 0
	pool := payloadbudget.New(4096)
	m := New(Config{BatchSize: 10, ForwardingPayloadPool: pool, BatchSink: func(b *pipeline.PacketBatch) error { accepted += len(b.Packets); return nil }}, &flowStats{}, nil, ctx, nil)
	defer func() { cancel(); m.Wait() }()
	_, err := m.AddObservedPacket(learnedPacket())
	require.ErrorIs(t, err, ErrCaptureProvenance, "missing validator denies typed evidence under ordinary owner")
	require.Zero(t, pool.Snapshot().Bytes)
	m.config.ValidateCaptureSelection = func(e *pipeline.PacketEnvelope) bool {
		checks++
		return e.LearnedCaptureEvidence.Candidates[0].SubjectIncarnation == "request-1" && string(e.LearnedCaptureEvidence.Candidates[1].GetLegacyMediaRule()) == "original-signed-media-rule"
	}
	candidate := learnedPacket()
	_, err = m.AddObservedPacket(candidate)
	require.NoError(t, err)
	require.EqualValues(t, proto.Size(candidate.LearnedCaptureEvidence), pool.Snapshot().Bytes)
	m.SendBatch()
	require.Equal(t, 1, accepted)
	require.Equal(t, 2, checks, "typed evidence is checked at both producer boundaries")
	require.Zero(t, pool.Snapshot().Bytes)
	candidate = learnedPacket()
	_, err = m.AddObservedPacket(candidate)
	require.NoError(t, err)
	candidate.LearnedCaptureEvidence.Candidates[0].SubjectIncarnation = "request-2"
	m.SendBatch()
	require.Equal(t, 1, accepted, "candidate identity mutation must not inherit another subject")
	candidate = learnedPacket()
	_, err = m.AddObservedPacket(candidate)
	require.NoError(t, err)
	candidate.LearnedCaptureEvidence.Candidates[1].GetLegacyMediaRule()[0] = 'x'
	m.SendBatch()
	require.Equal(t, 1, accepted, "original signed proof is revalidated at sealing")
	candidate = learnedPacket()
	_, err = m.AddObservedPacket(candidate)
	require.NoError(t, err)
	m.config.ValidateCaptureSelection = nil
	m.SendBatch()
	require.Equal(t, 1, accepted, "missing authority check at sealing fails closed")
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestLearnedEvidenceSchemaCannotBeBypassedByPermissiveAuthorityCallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	accepted := 0
	m := New(Config{BatchSize: 10, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true }, BatchSink: func(b *pipeline.PacketBatch) error { accepted += len(b.Packets); return nil }}, &flowStats{}, nil, ctx, nil)
	defer func() { cancel(); m.Wait() }()
	candidate := learnedPacket()
	candidate.CaptureSelectionProof = []byte("contradictory-legacy-proof")
	_, err := m.AddObservedPacket(candidate)
	require.ErrorIs(t, err, ErrCaptureProvenance)
	candidate = learnedPacket()
	candidate.LearnedCaptureEvidence.Version++
	_, err = m.AddObservedPacket(candidate)
	require.ErrorIs(t, err, ErrCaptureProvenance)
	candidate = learnedPacket()
	_, err = m.AddObservedPacket(candidate)
	require.NoError(t, err)
	candidate.LearnedCaptureEvidence.Version++
	m.SendBatch()
	require.Zero(t, accepted, "unknown schema introduced after admission is refused")
	candidate = learnedPacket()
	_, err = m.AddObservedPacket(candidate)
	require.NoError(t, err)
	candidate.CaptureSelectionProof = []byte("contradictory-legacy-proof")
	m.SendBatch()
	require.Zero(t, accepted, "contradictory evidence introduced after admission is refused")
}

func TestDiskReplayKeepsCaptureEvidenceCreditAfterDecoding(t *testing.T) {
	pool := payloadbudget.New(4096)
	m := New(Config{BatchSize: 2, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir()}, &flowStats{}, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	learned := learnedPacket().LearnedCaptureEvidence
	typedProof, err := proto.Marshal(&management.MediaRule{Id: "typed", Revision: 2, CaptureSignature: []byte("typed-signature")})
	require.NoError(t, err)
	learned.Candidates[1].Proof = &evidence.LearnedCandidate_LegacyMediaRule{LegacyMediaRule: typedProof}
	legacy, err := proto.Marshal(&management.MediaRule{Id: "legacy", Revision: 1, CaptureSignature: []byte("legacy-signature")})
	require.NoError(t, err)
	packets := []*data.CapturedPacket{
		{Data: []byte{1, 2}, LearnedCaptureEvidence: learned},
		{Data: []byte{3, 4, 5}, CaptureSelectionProof: legacy},
	}
	require.NoError(t, m.diskBuffer.Write(&data.PacketBatch{Packets: packets}))
	batch, settled, err := m.readBudgetedDiskBatch()
	require.NoError(t, err)
	require.Zero(t, settled.PacketProducts)
	require.Len(t, batch.Packets, 2)
	require.True(t, proto.Equal(learned, batch.Packets[0].LearnedCaptureEvidence))
	require.Equal(t, legacy, batch.Packets[1].CaptureSelectionProof)
	require.EqualValues(t, 5+len(legacy)+proto.Size(learned), pool.Snapshot().Bytes)
	batch.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}
