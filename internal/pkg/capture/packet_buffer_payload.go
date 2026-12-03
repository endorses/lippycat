package capture

import (
	"context"
	"crypto/rand"
	"errors"
	"math"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// ErrPacketPayloadTooLarge reports a record which can never fit the selected
// input lane's byte allowance. Lossless callers must not wait forever for it.
var ErrPacketPayloadTooLarge = errors.New("packet exceeds input payload byte allowance")
var errInputPayloadFull = errors.New("packet input payload byte allowance is full")

// inputPayloadPool counts retained packet data in input lanes, admission and
// the merger's in-flight value. Output and downstream collectors are excluded.
// Regular occupancy is a subset of total occupancy, not a second allocation.
type inputPayloadPool struct {
	ownerEpoch               string
	mu                       sync.Mutex
	totalLimit, regularLimit uint64
	total, regular           uint64
	changed                  chan struct{}
}

type inputPayloadLease struct {
	pool    *inputPayloadPool
	bytes   uint64
	regular bool // Set before enqueue; immutable after publication.
	once    sync.Once
}

// RegularInputPayloadLimit returns the regular lane's share of a capture buffer's
// configured byte allowance, rounded down without overflowing uint64.
func RegularInputPayloadLimit(total uint64) uint64 {
	return total/4*3 + (total%4*3)/4
}

func newInputPayloadPool(total uint64) *inputPayloadPool {
	if total == 0 {
		return nil
	}
	return &inputPayloadPool{ownerEpoch: rand.Text(), totalLimit: total, regularLimit: RegularInputPayloadLimit(total), changed: make(chan struct{})}
}
func (p *inputPayloadPool) acquire(ctx context.Context, pb *PacketBuffer, n uint64, regular, blocking bool) (*inputPayloadLease, error) {
	if p == nil || n == 0 {
		return nil, nil
	}
	if n > p.totalLimit || regular && n > p.regularLimit {
		return nil, ErrPacketPayloadTooLarge
	}
	for {
		if err := pb.sendUnavailable(ctx); err != nil {
			return nil, err
		}
		p.mu.Lock()
		if n <= p.totalLimit-p.total && (!regular || n <= p.regularLimit-p.regular) {
			p.total += n
			if regular {
				p.regular += n
			}
			p.mu.Unlock()
			return &inputPayloadLease{pool: p, bytes: n, regular: regular}, nil
		}
		changed := p.changed
		p.mu.Unlock()
		if !blocking {
			return nil, errInputPayloadFull
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-pb.ctx.Done():
			return nil, pb.ctx.Err()
		case <-pb.tcpEnqueueGate.stopped:
			return nil, ErrPacketBufferClosed
		}
	}
}
func (l *inputPayloadLease) enterRegular() bool {
	if l == nil || l.regular {
		return true
	}
	p := l.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if l.bytes > p.regularLimit-p.regular {
		return false
	}
	p.regular += l.bytes
	l.regular = true
	return true
}
func (l *inputPayloadLease) release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		p := l.pool
		p.mu.Lock()
		defer p.mu.Unlock()
		p.total -= l.bytes
		if l.regular {
			p.regular -= l.bytes
		}
		close(p.changed)
		p.changed = make(chan struct{})
	})
}

// A live logical packet can still use its ordinary queue allowance when
// retaining private connection evidence would exceed a configured byte limit.
func (pb *PacketBuffer) reserveLiveInput(pkt PacketInfo, regular bool) (PacketInfo, error) {
	ctx := context.Background()
	for {
		var err error
		pkt, err = pb.reserveForwardingPayload(ctx, pkt, false)
		if err == nil {
			pkt, err = pb.reserveInputPayload(ctx, pkt, regular, false)
		}
		if err == nil || pkt.LiveUDPConnFragments == nil ||
			!(errors.Is(err, payloadbudget.ErrTooLarge) || errors.Is(err, payloadbudget.ErrFull) || errors.Is(err, ErrPacketPayloadTooLarge) || errors.Is(err, errInputPayloadFull)) {
			return pkt, err
		}
		pkt.ReleaseForwardingPayload()
		pkt.forwardingPayload = nil
		pkt.LiveUDPConnFragments = nil
	}
}

func (pb *PacketBuffer) enqueueLiveRegular(pkt *PacketInfo) bool {
	if pkt.LiveUDPConnFragments != nil && !pkt.inputPayload.enterRegular() {
		pkt.releaseInputPayload()
		pkt.ReleaseForwardingPayload()
		pkt.inputPayload, pkt.forwardingPayload, pkt.LiveUDPConnFragments = nil, nil, nil
		var err error
		*pkt, err = pb.reserveLiveInput(*pkt, true)
		if err != nil {
			return false
		}
	}
	return pb.enqueueRegular(*pkt, false)
}

func (pb *PacketBuffer) reserveInputPayload(ctx context.Context, pkt PacketInfo, regular, blocking bool) (PacketInfo, error) {
	var n uint64
	if pkt.Packet != nil {
		var valid bool
		n, valid = pkt.OriginalRecord().RetainedPayloadBytes(pkt.Packet.Data())
		group := pkt.FragmentOriginalRecords()
		if group == nil {
			group = pkt.LiveUDPConnFragments
		}
		if group != nil {
			size := uint64(len(group.Data()))
			if size > math.MaxUint64-n {
				return pkt, ErrPacketPayloadTooLarge
			}
			n += size
		}
		if !valid {
			return pkt, ErrPacketPayloadTooLarge
		}
	}
	lease, err := pb.inputPayload.acquire(ctx, pb, n, regular, blocking)
	if err != nil {
		return pkt, err
	}
	pkt.inputPayload = lease
	return pkt, nil
}
func (pkt PacketInfo) releaseInputPayload() { pkt.inputPayload.release() }

func (pb *PacketBuffer) applyInputPayloadSnapshot(s *PacketBufferSnapshot) {
	forwarding := pb.forwardingPayload.ReservationSnapshot()
	s.ForwardingPayloadAvailable = forwarding.OwnerEpoch != ""
	s.ForwardingPayloadOwnerEpoch = forwarding.OwnerEpoch
	s.ForwardingPayloadBytes, s.ForwardingPayloadByteLimit = forwarding.ReservedBytes, forwarding.Limit
	s.ForwardingPayloadBackingBytes, s.ForwardingPayloadDiskCreditBytes = forwarding.BackingBytes, forwarding.DiskCreditBytes
	s.ForwardingPayloadMetadataBytes = forwarding.MetadataBytes
	s.ForwardingPayloadAllocationGroups = forwarding.AllocationGroups
	p := pb.inputPayload
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s.InputPayloadAvailable = p.ownerEpoch != ""
	s.InputPayloadOwnerEpoch = p.ownerEpoch
	s.InputPayloadBytes = p.total
	s.RegularInputPayloadBytes = p.regular
	s.InputPayloadByteLimit = p.totalLimit
	s.RegularInputPayloadByteLimit = p.regularLimit
}

// Once the merger exits, cancellation/input closure makes every active sender
// finish. Serialize new senders while joining and draining abandoned input
// values. A later sender can only observe the canceled/closed admission gate.
func (pb *PacketBuffer) releaseAbandonedInputPayloads() {
	pb.sendersMu.Lock()
	defer pb.sendersMu.Unlock()
	pb.sendersWg.Wait()
	for _, lane := range []chan PacketInfo{pb.ch, pb.sipCh} {
		for {
			select {
			case pkt, ok := <-lane:
				if !ok {
					goto next
				}
				pb.retirePacket(pkt)
				pb.releaseRegularTCP(pkt)
			default:
				goto next
			}
		}
	next:
	}
}
