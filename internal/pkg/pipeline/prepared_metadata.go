package pipeline

import (
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

type preparedMetadata struct {
	pool    *payloadbudget.Pool
	credit  *payloadbudget.MetadataCredit
	encoded *payloadbudget.Lease
	bytes   uint64
}

func (p *preparedMetadata) release() {
	if p == nil {
		return
	}
	p.encoded.Release()
	p.credit.Close()
}

// ReplacePreparedMetadata admits the complete normalization cost before build.
// build must only encode/clone immutable metadata and must not reenter envelope
// ownership. New and old representations coexist until installation succeeds.
// Queue admission and final release make this envelope immutable to replacement.
func (p *PacketEnvelope) ReplacePreparedMetadata(pool *payloadbudget.Pool, bytes uint64, build func() (*Metadata, error)) error {
	if p == nil || build == nil {
		return fmt.Errorf("prepare packet metadata: nil envelope or builder")
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.forwardingPayloadClaimed || p.forwardingPayloadReleased || p.preparedMetadataReleased {
		return fmt.Errorf("prepare packet metadata: packet envelope is already admitted or released")
	}
	var credit *payloadbudget.MetadataCredit
	var err error
	if bytes != 0 {
		credit, err = pool.TryMetadataCredit(bytes)
	}
	if err != nil {
		return err
	}
	return p.installPreparedMetadata(pool, credit, bytes, build)
}

// ReserveForwardingPayloadAndMetadata admits an independently retained original
// together with the metadata it needs. A failed attempt can be retried without
// carrying any reservation for the attempted representation.
func (p *PacketEnvelope) ReserveForwardingPayloadAndMetadata(pool *payloadbudget.Pool, bytes uint64, build func() (*Metadata, error)) error {
	return p.ReserveForwardingPayloadAndMetadataWithPolicy(pool, bytes, build, nil)
}

// ReserveForwardingPayloadAndMetadataWithPolicy funds a new batch's policy with
// the packet backing and its metadata in the same admission attempt.
func (p *PacketEnvelope) ReserveForwardingPayloadAndMetadataWithPolicy(pool *payloadbudget.Pool, bytes uint64, build func() (*Metadata, error), policy *BatchCapturePolicy) error {
	if p == nil || build == nil {
		return fmt.Errorf("prepare packet metadata: nil envelope or builder")
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.forwardingPayloadClaimed || p.forwardingPayloadReleased || p.preparedMetadataReleased || p.Metadata != nil {
		return fmt.Errorf("packet envelope already has forwarding payload or metadata")
	}
	proofBytes := p.borrowedCaptureSelectionProofBytes()
	if proofBytes > math.MaxUint64-bytes {
		return payloadbudget.ErrTooLarge
	}
	needed, err := policy.withBytes(bytes + proofBytes)
	if err != nil {
		return err
	}
	lease, credit, err := pool.TryAcquirePacketAndMetadata(p.PhysicalBacking(), p.Data, p.forwardingExtraPayload(), needed)
	if err != nil {
		return err
	}
	proof, proofLease, err := p.copyBorrowedCaptureSelectionProof(credit)
	if err != nil {
		credit.Close()
		lease.Release()
		return err
	}
	if err := policy.detach(credit); err != nil {
		credit.Close()
		proofLease.Release()
		lease.Release()
		return err
	}
	if err := p.installPreparedMetadata(pool, credit, bytes, build); err != nil {
		policy.Release()
		proofLease.Release()
		lease.Release()
		return err
	}
	p.installForwardingCaptureSelectionProof(proof, proofLease)
	p.forwardingPayload, p.forwardingPayloadClaimed = lease, true
	return nil
}

// Caller owns the forwarding payload lock and transfers the credit on entry.
func (p *PacketEnvelope) installPreparedMetadata(pool *payloadbudget.Pool, credit *payloadbudget.MetadataCredit, bytes uint64, build func() (*Metadata, error)) error {
	next, err := build()
	if err != nil {
		credit.Close()
		return err
	}
	var encoded *payloadbudget.Lease
	if next != nil {
		encoded, err = credit.AcquirePayload(next.Payload)
		if err != nil {
			credit.Close()
			return err
		}
	}
	var prepared *preparedMetadata
	if pool != nil && next != nil {
		prepared = &preparedMetadata{pool: pool, credit: credit, encoded: encoded, bytes: bytes}
	} else {
		encoded.Release()
		credit.Close()
	}
	old := p.preparedMetadata
	p.Metadata, p.preparedMetadata = next, prepared
	old.release()
	return nil
}

// ReleasePreparedMetadata ends only preparation ownership, without claiming or
// releasing the whole packet's queue payload. It terminally fences subsequent
// preparation/queue admission and is safe to repeat at refusal.
func (p *PacketEnvelope) ReleasePreparedMetadata() {
	if p == nil {
		return
	}
	p.forwardingPayloadMu.Lock()
	old := p.preparedMetadata
	p.preparedMetadata = nil
	p.preparedMetadataReleased = true
	p.forwardingPayloadMu.Unlock()
	old.release()
}

// PreparedMetadataReservationBytes is the original full normalization allowance
// for the installed representation, including its independently encoded span.
func (p *PacketEnvelope) PreparedMetadataReservationBytes() uint64 {
	if p == nil {
		return 0
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.preparedMetadata == nil {
		return 0
	}
	return p.preparedMetadata.bytes
}

// PreparedMetadataResidualBytes excludes the encoded span already counted by
// the queue's array-union lease. These units must never be summed with the full
// preparation allowance for that same representation.
func (p *PacketEnvelope) PreparedMetadataResidualBytes() uint64 {
	if p == nil {
		return 0
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.preparedMetadata == nil {
		return 0
	}
	return p.preparedMetadata.credit.Remaining()
}

// TransferPreparedMetadata admits the identical immutable representation to an
// independent bounded owner before releasing its preparation allowance. admit
// must be nonblocking, attach the new owner's lease before success, and never
// reenter envelope ownership. It grants no whole-packet queue admission.
func (p *PacketEnvelope) TransferPreparedMetadata(admit func(*Metadata, uint64) error) error {
	if p == nil {
		return nil
	}
	p.forwardingPayloadMu.Lock()
	defer p.forwardingPayloadMu.Unlock()
	if p.forwardingPayloadClaimed || p.forwardingPayloadReleased || p.preparedMetadataReleased {
		return fmt.Errorf("transfer packet metadata: packet envelope is already admitted or released")
	}
	old := p.preparedMetadata
	if old == nil {
		return nil
	}
	if admit == nil {
		return fmt.Errorf("transfer packet metadata: independent owner admission is required")
	}
	if p.Metadata == nil || uint64(len(p.Metadata.Payload)) > old.bytes {
		return fmt.Errorf("transfer packet metadata: invalid prepared representation")
	}
	if err := admit(p.Metadata, old.bytes); err != nil {
		return err
	}
	p.preparedMetadata = nil
	old.release()
	return nil
}
