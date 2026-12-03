package pipeline

import (
	"bytes"
	"math"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// BatchCapturePolicy initially borrows a stable publication for one admission
// attempt. A successful first packet detaches the bytes under a pool lease.
type BatchCapturePolicy struct {
	encoded []byte
	lease   *payloadbudget.Lease
}

func NewBatchCapturePolicy(encoded []byte) *BatchCapturePolicy {
	if len(encoded) == 0 {
		return nil
	}
	return &BatchCapturePolicy{encoded: encoded}
}

func (p *BatchCapturePolicy) withBytes(other uint64) (uint64, error) {
	if p == nil {
		return other, nil
	}
	size := uint64(len(p.encoded))
	if size > math.MaxUint64-other {
		return 0, payloadbudget.ErrTooLarge
	}
	return other + size, nil
}

func (p *BatchCapturePolicy) detach(credit *payloadbudget.MetadataCredit) error {
	if p == nil {
		return nil
	}
	encoded := bytes.Clone(p.encoded)
	lease, err := credit.AcquirePayload(encoded)
	if err != nil {
		return err
	}
	p.encoded, p.lease = encoded, lease
	return nil
}

// Release ends the policy reservation of a batch discarded before sealing.
func (p *BatchCapturePolicy) Release() {
	if p != nil {
		p.lease.Release()
	}
}

// TakeCapturePolicy transfers the first packet's policy reservation to the sealed batch.
func (b *PacketBatch) TakeCapturePolicy(p *BatchCapturePolicy) {
	if p != nil {
		b.SignedCapturePolicy, b.capturePolicyLease = p.encoded, p.lease
		p.encoded, p.lease = nil, nil
	}
}

// AdoptCapturePolicyCredit transfers disk replay credit to the decoded policy.
func (b *PacketBatch) AdoptCapturePolicyCredit(credit *payloadbudget.Credit) error {
	if len(b.SignedCapturePolicy) == 0 {
		return nil
	}
	lease, err := credit.Acquire(nil, b.SignedCapturePolicy)
	if err == nil {
		b.capturePolicyLease = lease
	}
	return err
}

// ReleaseForwardingPayload ends all forwarding reservations held by this batch.
func (b *PacketBatch) ReleaseForwardingPayload() {
	if b == nil {
		return
	}
	b.capturePolicyLease.Release()
	b.diskSourceText.Close()
	for _, packet := range b.Packets {
		packet.ReleaseForwardingPayload()
	}
}
