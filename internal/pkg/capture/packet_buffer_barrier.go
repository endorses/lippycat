package capture

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

type packetDrainBarrier struct {
	ctx      context.Context
	emitted  chan struct{}
	consumed chan struct{}
	once     sync.Once
}

// RunDrainBarrier acknowledges a buffer control marker and reports whether this
// value is a marker. Consumers call it before treating a value as a packet, after
// synchronously processing all preceding values. Markers carry no observations
// and must not enter packet accounting, analysis, selection or transport.
func (p PacketInfo) RunDrainBarrier() bool {
	if p.drainBarrier == nil {
		return false
	}
	p.drainBarrier.once.Do(func() { close(p.drainBarrier.consumed) })
	return true
}

// Drain waits until the consumer has acknowledged all previously admitted
// packets. It serializes with admission and sends a marker through the existing
// merger/output, after both input lanes. No queue sampling or packet removal is
// used. The active consumer must call RunDrainBarrier before normal processing;
// this joins synchronous consumption, not detached parser or event workers.
// Policy boundaries first quiesce their capture producers, then call Drain.
func (pb *PacketBuffer) Drain(ctx context.Context) error {
	return pb.drain(ctx, &packetDrainBarrier{ctx: ctx, emitted: make(chan struct{}), consumed: make(chan struct{})})
}

// WithDrainedInputs runs publish after every previously admitted packet has
// reached the consumer under the prior policy. Admission stays closed until
// publish returns. The callback must not wait for packet admission or closure.
// Detached parser work keeps the selection snapshots it already acquired.
func (pb *PacketBuffer) WithDrainedInputs(ctx context.Context, publish func() error) error {
	return pb.drainBefore(ctx, &packetDrainBarrier{ctx: ctx, emitted: make(chan struct{}), consumed: make(chan struct{})}, publish)
}

func (pb *PacketBuffer) drain(ctx context.Context, barrier *packetDrainBarrier) error {
	return pb.drainBefore(ctx, barrier, nil)
}

func (pb *PacketBuffer) drainBefore(ctx context.Context, barrier *packetDrainBarrier, publish func() error) error {
	if pb.drainRequests == nil {
		return errors.New("packet buffer has no drain control path")
	}
	if err := pb.sendUnavailable(ctx); err != nil {
		return err
	}
	pb.sendersMu.Lock()
	if atomic.LoadInt32(&pb.closed) != 0 {
		pb.sendersMu.Unlock()
		return ErrPacketBufferClosed
	}
	pb.sendersWg.Add(1)
	pb.sendersMu.Unlock()
	var ack <-chan struct{}
	// A plain drain releases admission before its consumer wait. A publisher
	// holds admission throughout its wait, which the input fence can cancel.
	emitErr := func() error {
		defer pb.sendersWg.Done()
		if err := pb.lockEnqueue(ctx); err != nil {
			return err
		}
		defer pb.tcpEnqueueGate.unlock()
		// Retain only this request on the calling stack; the merger does not
		// create a separate control queue or goroutine.
		select {
		case pb.drainRequests <- barrier:
		case <-ctx.Done():
			return ctx.Err()
		case <-pb.ctx.Done():
			return pb.ctx.Err()
		case <-pb.tcpEnqueueGate.stopped:
			return ErrPacketBufferClosed
		}
		select {
		case <-barrier.emitted:
			if publish != nil {
				if err := pb.waitDrain(ctx, barrier.consumed); err != nil {
					return err
				}
				if err := pb.sendUnavailable(ctx); err != nil {
					return err
				}
				return publish()
			}
			// Carry the acknowledgement to the outer consumer wait.
			ack = barrier.consumed
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-pb.ctx.Done():
			return pb.ctx.Err()
		case <-pb.tcpEnqueueGate.stopped:
			return ErrPacketBufferClosed
		}
	}()
	if emitErr != nil || publish != nil {
		return emitErr
	}
	return pb.waitDrain(ctx, ack)
}

func (pb *PacketBuffer) waitDrain(ctx context.Context, ack <-chan struct{}) error {
	select {
	case <-ack:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	case <-pb.ctx.Done():
		return pb.ctx.Err()
	case <-pb.tcpEnqueueGate.stopped:
		return ErrPacketBufferClosed
	}
}

// emitDrainBarrier runs only in the merger while the caller holds the common
// admission gate. Therefore both lanes have a finite, fixed set of predecessors.
func (pb *PacketBuffer) emitDrainBarrier(barrier *packetDrainBarrier) bool {
	for {
		select {
		case <-barrier.ctx.Done():
			return true
		case <-pb.ctx.Done():
			return false
		case <-pb.tcpEnqueueGate.stopped:
			return true
		default:
		}
		select {
		case pkt, ok := <-pb.sipCh:
			if !ok {
				return true
			}
			if !pb.emitPacket(pkt) {
				return false
			}
			continue
		default:
		}
		select {
		case pkt, ok := <-pb.ch:
			if !ok {
				return true
			}
			if !pb.emitPacket(pkt) {
				return false
			}
			continue
		default:
		}
		select {
		case pb.mergedCh <- PacketInfo{drainBarrier: barrier}:
			close(barrier.emitted)
			return true
		case <-barrier.ctx.Done():
			return true
		case <-pb.ctx.Done():
			return false
		case <-pb.tcpEnqueueGate.stopped:
			return true
		}
	}
}

// IsDrainBarrier reports a control marker without acknowledging its consumer barrier.
func (p PacketInfo) IsDrainBarrier() bool { return p.drainBarrier != nil }
