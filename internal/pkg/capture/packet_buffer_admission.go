package capture

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

var (
	ErrPacketBufferClosed = errors.New("packet buffer is closed")
	ErrPacketBufferPaused = errors.New("lossless packet buffer admission does not support capture pause")
)

// All producers share one gate: cancellation must not introduce an independent
// lane-selection lock that lets priority data overtake its regular predecessor.
// Lazy initialization also supports internal test buffers without a merger.
type packetAdmissionGate struct {
	once     sync.Once
	stopOnce sync.Once
	held     chan struct{}
	stopped  chan struct{}
}

func (g *packetAdmissionGate) init() {
	g.once.Do(func() { g.held = make(chan struct{}, 1); g.stopped = make(chan struct{}) })
}
func (g *packetAdmissionGate) stop() {
	g.init()
	g.stopOnce.Do(func() { close(g.stopped) })
}
func (g *packetAdmissionGate) unlock() { <-g.held }

// FenceInputs permanently refuses new packet input and wakes blocked admissions.
// It does not wait for senders, hooks or the merger, cancel the buffer, close
// channels, or remove accepted packets. An admission already in progress may
// finish its selected send. CloseInputs still owns joining those admissions and
// closing the lanes; Close still owns terminal cancellation and cleanup.
func (pb *PacketBuffer) FenceInputs() {
	if pb == nil {
		return
	}
	pb.inputStopped.Store(true)
	pb.tcpEnqueueGate.stop()
}

func (pb *PacketBuffer) sendUnavailable(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := pb.ctx.Err(); err != nil {
		return err
	}
	if pb.inputStopped.Load() || atomic.LoadInt32(&pb.closed) != 0 {
		return ErrPacketBufferClosed
	}
	return nil
}
func (pb *PacketBuffer) lockEnqueue(ctx context.Context) error {
	pb.tcpEnqueueGate.init()
	if err := pb.sendUnavailable(ctx); err != nil {
		return err
	}
	select {
	case pb.tcpEnqueueGate.held <- struct{}{}:
		if err := pb.sendUnavailable(ctx); err != nil {
			pb.tcpEnqueueGate.unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-pb.ctx.Done():
		return pb.ctx.Err()
	case <-pb.tcpEnqueueGate.stopped:
		return ErrPacketBufferClosed
	}
}

// SendBlockingContext admits one packet without overflowing either input lane.
// It waits for lane serialization and capacity until the caller, the buffer, or
// input closure cancels admission. Capture pause returns ErrPacketBufferPaused;
// unlike live Send it never silently discards a paused finite-source record.
// Cancellation/backpressure does not increment drop or demotion counters.
func (pb *PacketBuffer) SendBlockingContext(ctx context.Context, pkt PacketInfo) error {
	if err := pb.sendUnavailable(ctx); err != nil {
		return err
	}
	pb.pauseMu.RLock()
	pause := pb.pauseFn
	pb.pauseMu.RUnlock()
	if pause != nil && pause() {
		return ErrPacketBufferPaused
	}
	pb.sendersMu.Lock()
	if pb.inputStopped.Load() || atomic.LoadInt32(&pb.closed) != 0 {
		pb.sendersMu.Unlock()
		return ErrPacketBufferClosed
	}
	pb.sendersWg.Add(1)
	pb.sendersMu.Unlock()
	defer pb.sendersWg.Done()
	if err := pb.lockEnqueue(ctx); err != nil {
		return err
	}
	defer pb.tcpEnqueueGate.unlock()
	// A preceding sender may have blocked while interactive pause changed.
	pb.pauseMu.RLock()
	pause = pb.pauseFn
	pb.pauseMu.RUnlock()
	if pause != nil && pause() {
		return ErrPacketBufferPaused
	}
	sip := pb.isSIPPacketInfo(pkt)
	ordered := sip && pb.hasRegularTCPPredecessor(pkt)
	var reserveErr error
	pkt, reserveErr = pb.reserveForwardingPayload(ctx, pkt, true)
	if reserveErr == nil {
		pkt, reserveErr = pb.reserveInputPayload(ctx, pkt, !sip || ordered, true)
	}
	if reserveErr != nil {
		pkt.ReleaseForwardingPayload()
		return reserveErr
	}
	admitted := false
	defer func() {
		if !admitted {
			pkt.releaseInputPayload()
			pkt.ReleaseForwardingPayload()
		}
	}()
	if sip && !ordered {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-pb.ctx.Done():
			return pb.ctx.Err()
		case <-pb.tcpEnqueueGate.stopped:
			return ErrPacketBufferClosed
		case pb.sipCh <- pkt:
			admitted = true
			pb.incrementCounter(&pb.sipClassified)
			return nil
		}
	}
	pkt = pb.trackRegularTCP(pkt)
	sent := false
	defer func() {
		if !sent {
			pb.releaseRegularTCP(pkt)
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-pb.ctx.Done():
		return pb.ctx.Err()
	case <-pb.tcpEnqueueGate.stopped:
		return ErrPacketBufferClosed
	case pb.ch <- pkt:
		sent = true
		admitted = true
		if sip {
			pb.incrementCounter(&pb.sipClassified)
			pb.incrementCounter(&pb.sipOrdered)
		}
		return nil
	}
}
