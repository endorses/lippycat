package pipeline

import (
	"bytes"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// BorrowCaptureSelectionProof lets the synchronous hunter callback validate the
// caller's immutable proof before it takes forwarding ownership. Successful
// admission always detaches this field before it enters the queue.
func (p *PacketEnvelope) BorrowCaptureSelectionProof(proof []byte) {
	p.CaptureSelectionProof = nil
	if len(proof) != 0 {
		p.CaptureSelectionProof = proof
	}
	p.captureSelectionProofBorrowed = len(proof) != 0
}

// BorrowedCaptureSelectionProofBytes is the upcoming detached-copy allowance.
func (p *PacketEnvelope) BorrowedCaptureSelectionProofBytes() uint64 {
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	return p.borrowedCaptureSelectionProofBytes()
}

func (p *PacketEnvelope) borrowedCaptureSelectionProofBytes() uint64 {
	if !p.captureSelectionProofBorrowed {
		return 0
	}
	return uint64(len(p.CaptureSelectionProof))
}

// copyBorrowedCaptureSelectionProof consumes prepaid copy bytes from credit.
// The caller either installs the detached bytes or releases the returned lease.
func (p *PacketEnvelope) copyBorrowedCaptureSelectionProof(credit *payloadbudget.MetadataCredit) ([]byte, *payloadbudget.Lease, error) {
	if p.borrowedCaptureSelectionProofBytes() == 0 {
		return nil, nil, nil
	}
	proof := bytes.Clone(p.CaptureSelectionProof)
	lease, err := credit.AcquirePayload(proof)
	if err != nil {
		return nil, nil, err
	}
	return proof, lease, nil
}

func (p *PacketEnvelope) installForwardingCaptureSelectionProof(proof []byte, lease *payloadbudget.Lease) {
	if p.captureSelectionProofBorrowed {
		p.CaptureSelectionProof = proof
		p.captureSelectionProofLease = lease
		p.captureSelectionProofBorrowed = false
	}
}
