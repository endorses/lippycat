package capture

import (
	"context"
	"errors"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

type finiteForwardingGate struct {
	mu       sync.Mutex
	active   *finiteForwardingLease
	pressure chan struct{}
}

type finiteForwardingLease struct {
	gate  *finiteForwardingGate
	lease *payloadbudget.Lease
	done  chan struct{}
}

// Copies of PacketInfo share one release. The next reader cannot own backing
// until the sole raw holder releases its reference after processing.
func (l *finiteForwardingLease) release() {
	if l == nil {
		return
	}
	g := l.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == l {
		l.lease.Release()
		g.active = nil
		close(l.done)
	}
}

// ReleaseProcessedForwardingBytes releases the consumed input after native
// processing. Keep the reader gate until ordered publication returns, so the
// next raw input cannot take memory needed by the current publication.
func (p *PacketInfo) ReleaseProcessedForwardingBytes() {
	l := p.finiteForwardingPayload
	if l == nil {
		return
	}
	// Keep only the gate token in the consumer's stack while it drains.
	*p = PacketInfo{finiteForwardingPayload: l}
	g := l.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == l {
		l.lease.Release()
		l.lease = nil
	}
}

// The queue's enqueue gate serializes new raw holders and excludes another
// input admission while this one waits.
func (pb *PacketBuffer) reserveFiniteForwardingPayload(ctx context.Context, original payloadbudget.PhysicalBacking, data, extra []byte, blocking bool) (*finiteForwardingLease, error) {
	g := pb.finiteForwarding
	g.mu.Lock()
	current := g.active
	g.mu.Unlock()
	if current != nil {
		if !blocking {
			return nil, payloadbudget.ErrFull
		}
		if err := pb.waitFiniteForwarding(ctx, current.done); err != nil {
			return nil, err
		}
	}
	for {
		if err := pb.sendUnavailable(ctx); err != nil {
			return nil, err
		}
		changed := pb.forwardingPayload.Changes()
		lease, err := pb.forwardingPayload.TryAcquireWithExtra(original, data, extra)
		if err == nil {
			holder := &finiteForwardingLease{gate: g, lease: lease, done: make(chan struct{})}
			g.mu.Lock()
			g.active = holder
			g.mu.Unlock()
			return holder, nil
		}
		if !blocking || !errors.Is(err, payloadbudget.ErrFull) {
			return nil, err
		}
		select {
		case g.pressure <- struct{}{}:
		default:
		}
		if err := pb.waitFiniteForwarding(ctx, changed); err != nil {
			return nil, err
		}
	}
}

func (pb *PacketBuffer) waitFiniteForwarding(ctx context.Context, changed <-chan struct{}) error {
	select {
	case <-changed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-pb.ctx.Done():
		return pb.ctx.Err()
	case <-pb.tcpEnqueueGate.stopped:
		return ErrPacketBufferClosed
	}
}

// FiniteForwardingPressure requests publication of partial predecessors when
// the next raw record can fit the pool, but cannot fit alongside queued work.
func (pb *PacketBuffer) FiniteForwardingPressure() <-chan struct{} {
	if pb == nil || pb.finiteForwarding == nil {
		return nil
	}
	return pb.finiteForwarding.pressure
}

// FiniteForwardingUnion includes the canonical backing extents of the raw
// holder while deciding whether its selected representation can coexist.
func (pb *PacketBuffer) FiniteForwardingUnion(arrays ...[]byte) (uint64, error) {
	if pb != nil && pb.finiteForwarding != nil {
		g := pb.finiteForwarding
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.active != nil {
			return g.active.lease.UnionBytes(arrays...)
		}
	}
	return payloadbudget.UnionBytes(arrays...)
}
