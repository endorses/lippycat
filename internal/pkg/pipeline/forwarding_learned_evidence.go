package pipeline

import (
	"math"

	evidence "github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"google.golang.org/protobuf/proto"
)

// BorrowLearnedCaptureEvidence exposes a detached matcher snapshot to the
// synchronous selection checks. Successful admission owns a separate copy.
func (p *PacketEnvelope) BorrowLearnedCaptureEvidence(e *evidence.LearnedCaptureEvidence) {
	p.LearnedCaptureEvidence = e
	p.learnedCaptureEvidenceBorrowed = e != nil
}

// ClearLearnedCaptureEvidence drops typed attribution when the producer finds
// independent direct selection. The producer serializes this with consumers.
func (p *PacketEnvelope) ClearLearnedCaptureEvidence() {
	p.forwardingPayloadMu.Lock()
	credit := p.learnedCaptureEvidenceCredit
	p.LearnedCaptureEvidence = nil
	p.learnedCaptureEvidenceBorrowed = false
	p.learnedCaptureEvidenceCredit = nil
	p.forwardingPayloadMu.Unlock()
	credit.Close()
}

// CaptureEvidenceAdmissionBytes is the upcoming independent evidence allowance.
func (p *PacketEnvelope) CaptureEvidenceAdmissionBytes() (uint64, error) {
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	return p.captureEvidenceAdmissionBytes(0)
}

func (p *PacketEnvelope) captureEvidenceAdmissionBytes(other uint64) (uint64, error) {
	for _, bytes := range []uint64{radiusMetadataBytes(p.RADIUS), p.borrowedCaptureSelectionProofBytes(), p.learnedCaptureEvidenceBytes(), p.LocalSelection.RetainedBytes(), p.filterIDs().retainedBytes(p.LocalSelection)} {
		if bytes == math.MaxUint64 || bytes > math.MaxUint64-other {
			return 0, payloadbudget.ErrTooLarge
		}
		other += bytes
	}
	return other, nil
}

// Typed evidence uses an encoded-size allowance for candidate fields, framing,
// and signed proof bytes. The evidence schema separately bounds candidates.
func (p *PacketEnvelope) learnedCaptureEvidenceBytes() uint64 {
	return uint64(proto.Size(p.LearnedCaptureEvidence))
}

// The physical RADIUS frame already participates in the interval reservation.
func radiusMetadataBytes(o *radius.Observation) uint64 {
	if o == nil {
		return 0
	}
	n, ok := o.RetainedCloneSize()
	if !ok {
		return math.MaxUint64
	}
	return n - uint64(len(o.Packet))
}

type forwardingCaptureEvidence struct {
	radius      *radius.Observation
	radiusCost  *payloadbudget.MetadataCredit
	proof       []byte
	proofLease  *payloadbudget.Lease
	learned     *evidence.LearnedCaptureEvidence
	learnedCost *payloadbudget.MetadataCredit
	local       *LocalSelectionProof
	localCost   *payloadbudget.MetadataCredit
	ids         filterAttribution
	idCost      *payloadbudget.MetadataCredit
}

func (p *PacketEnvelope) prepareForwardingCaptureEvidence(credit *payloadbudget.MetadataCredit, budgeted bool) (forwardingCaptureEvidence, error) {
	proof, proofLease, err := p.copyBorrowedCaptureSelectionProof(credit)
	if err != nil {
		return forwardingCaptureEvidence{}, err
	}
	learnedCost, err := credit.Split(p.learnedCaptureEvidenceBytes())
	if err != nil {
		proofLease.Release()
		return forwardingCaptureEvidence{}, err
	}
	localCost, err := credit.Split(p.LocalSelection.RetainedBytes())
	if err != nil {
		learnedCost.Close()
		proofLease.Release()
		return forwardingCaptureEvidence{}, err
	}
	learned := p.LearnedCaptureEvidence
	if p.learnedCaptureEvidenceBorrowed {
		learned = proto.Clone(learned).(*evidence.LearnedCaptureEvidence)
	}
	local := p.LocalSelection.CloneOwnedIDs()
	ids := p.filterIDs()
	var idCost *payloadbudget.MetadataCredit
	if budgeted {
		text, count, bytes := ids.layout(local)
		idCost, err = credit.Split(bytes)
		if err != nil {
			localCost.Close()
			learnedCost.Close()
			proofLease.Release()
			return forwardingCaptureEvidence{}, err
		}
		ids = ids.freeze(text, count)
	}
	result := forwardingCaptureEvidence{radius: p.RADIUS, ids: ids, idCost: idCost, proof: proof, proofLease: proofLease, learned: learned, learnedCost: learnedCost, local: local, localCost: localCost}
	if budgeted && p.RADIUS != nil {
		result.radiusCost, err = credit.Split(radiusMetadataBytes(p.RADIUS))
		if err != nil {
			result.release()
			return forwardingCaptureEvidence{}, err
		}
		result.radius = p.RADIUS.CloneRetainedWithPacketBacking()
	}
	return result, nil
}

func (e forwardingCaptureEvidence) release() {
	e.proofLease.Release()
	e.learnedCost.Close()
	e.localCost.Close()
	e.idCost.Close()
	e.radiusCost.Close()
}

func (p *PacketEnvelope) installForwardingCaptureEvidence(e forwardingCaptureEvidence) {
	p.installForwardingCaptureSelectionProof(e.proof, e.proofLease)
	p.LearnedCaptureEvidence = e.learned
	p.learnedCaptureEvidenceBorrowed = false
	p.learnedCaptureEvidenceCredit = e.learnedCost
	p.AdoptForwardingLocalSelection(e.local, e.localCost)
	p.setFilterIDs(e.ids)
	p.filterAttributionCredit = e.idCost
	p.RADIUS, p.radiusMetadataCredit = e.radius, e.radiusCost
}
