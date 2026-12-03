package pipeline

import (
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/radius"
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

// ReserveDiskReplayPayload completes construction of a private overflow batch.
// All packet envelopes must be fresh. Raw backing and evidence are measured
// before pricing the metadata, so a replay never waits on its own reservations.
// prepare returns the pre-sized native metadata for the corresponding packet.
func (b *PacketBatch) ReserveDiskReplayPayload(pool *payloadbudget.Pool, replay *payloadbudget.Credit, metadataBytes uint64, proofAt func(int) *LocalSelectionProof, prepare func(int) (*Metadata, uint64, error), validateRADIUS func(int) (*radius.Observation, error)) (err error) {
	if !replay.OwnedBy(pool) {
		return fmt.Errorf("restore packet batch: missing or mismatched replay credit")
	}
	if err = b.AdoptCapturePolicyCredit(replay); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			b.ReleaseForwardingPayload()
		}
	}()
	for i, packet := range b.Packets {
		if err = packet.ReserveForwardingPayloadCredit(replay); err != nil {
			return err
		}
		var proof *LocalSelectionProof
		if proofAt != nil {
			proof = proofAt(i)
		}
		cost := packet.filterIDs().retainedBytes(proof)
		if cost == math.MaxUint64 || cost > math.MaxUint64-metadataBytes {
			return payloadbudget.ErrTooLarge
		}
		metadataBytes += cost
	}
	if metadataBytes != 0 {
		if err = replay.EnsureRemaining(metadataBytes); err != nil {
			return err
		}
		for i, packet := range b.Packets {
			var proof *LocalSelectionProof
			if proofAt != nil {
				proof = proofAt(i)
			}
			ids := packet.filterIDs()
			text, count, bytes := ids.layout(proof)
			idCredit, err := replay.TransferMetadata(bytes)
			if err != nil {
				return err
			}
			packet.filterAttributionCredit = idCredit
			packet.setFilterIDs(ids.freeze(text, count))
			metadata, size, err := prepare(i)
			if err != nil {
				return err
			}
			if metadata == nil {
				continue
			}
			credit, err := replay.TransferMetadata(size)
			if err != nil {
				return err
			}
			packet.forwardingPayloadMu.Lock()
			err = packet.adoptPreparedMetadata(pool, credit, size, metadata)
			packet.forwardingPayloadMu.Unlock()
			if err != nil {
				return err
			}
			packet.Stages = packet.Stages.With(StageDetected).With(StageAnalyzed)
		}
	}
	// A compact annotation can expand beyond the serialized prefix. Validate
	// and reserve observations one at a time after the other backings are paid.
	// Invalid claims leave the raw packet eligible under its existing policy.
	for i, packet := range b.Packets {
		observation, validationErr := validateRADIUS(i)
		packet.RADIUSValidationError = validationErr
		if observation == nil {
			continue
		}
		if err := packet.adoptDiskReplayRADIUS(replay, observation); err != nil {
			return err
		}
	}
	return b.reserveDiskReplaySourceText(replay)
}

// adoptDiskReplayRADIUS completes a privately held replay envelope after its
// raw packet has been reserved. The wire validator supplies a newly allocated
// physical frame. Only this record's credit can fund its frame and native graph.
func (p *PacketEnvelope) adoptDiskReplayRADIUS(replay *payloadbudget.Credit, observation *radius.Observation) error {
	size, ok := observation.RetainedCloneSize()
	if !ok {
		return payloadbudget.ErrTooLarge
	}
	if err := replay.EnsureRemaining(size); err != nil {
		return err
	}
	frame, err := replay.Acquire(nil, observation.Packet)
	if err != nil {
		return err
	}
	metadata, err := replay.TransferMetadata(size - uint64(len(observation.Packet)))
	if err != nil {
		frame.Release()
		return err
	}
	p.RADIUS = observation.CloneRetainedWithPacketBacking()
	p.radiusReplayPacket, p.radiusMetadataCredit = frame, metadata
	return nil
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
	evidenceAndMetadataBytes, err := p.captureEvidenceAdmissionBytes(bytes)
	if err != nil {
		return err
	}
	needed, err := policy.withBytes(evidenceAndMetadataBytes)
	if err != nil {
		return err
	}
	var inline [4][]byte
	lease, credit, err := pool.TryAcquireSpansWithMetadataCredit(p.AppendForwardingPayloadSpans(inline[:0]), needed)
	if err != nil {
		return err
	}
	evidence, err := p.prepareForwardingCaptureEvidence(credit, pool != nil)
	if err != nil {
		credit.Close()
		lease.Release()
		return err
	}
	if err := policy.detach(credit); err != nil {
		credit.Close()
		evidence.release()
		lease.Release()
		return err
	}
	if err := p.installPreparedMetadata(pool, credit, bytes, build); err != nil {
		policy.Release()
		evidence.release()
		lease.Release()
		return err
	}
	p.installForwardingCaptureEvidence(evidence)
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
	return p.adoptPreparedMetadata(pool, credit, bytes, next)
}

// The envelope owns the credit and adopts the fully prepared representation.
func (p *PacketEnvelope) adoptPreparedMetadata(pool *payloadbudget.Pool, credit *payloadbudget.MetadataCredit, bytes uint64, next *Metadata) error {
	var err error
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
