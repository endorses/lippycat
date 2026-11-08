package capture

import (
	"context"
	"errors"
)

// ReleaseForwardingPayload ends this capture queue consumer's reference. Parser
// retention is independently owned; forwarding admission acquires its own ref.
func (p PacketInfo) ReleaseForwardingPayload() { p.forwardingPayload.Release() }
func (pb *PacketBuffer) reserveForwardingPayload(ctx context.Context, pkt PacketInfo, blocking bool) (PacketInfo, error) {
	var data []byte
	if pkt.Packet != nil {
		data = pkt.Packet.Data()
	}
	var extra []byte
	if pkt.RADIUS != nil {
		extra = pkt.RADIUS.Packet
	}
	var err error
	if blocking {
		pkt.forwardingPayload, err = pb.forwardingPayload.AcquireUntilWithExtra(ctx, pkt.OriginalRecord(), data, extra, pb.ctx.Done(), pb.tcpEnqueueGate.stopped)
	} else {
		pkt.forwardingPayload, err = pb.forwardingPayload.TryAcquireWithExtra(pkt.OriginalRecord(), data, extra)
	}
	return pkt, err
}

// DiscardClosedOutput is final-owner cleanup after Close and after the sole
// consumer has joined. It never removes a successor's active capture work.
func (pb *PacketBuffer) DiscardClosedOutput() (uint64, error) {
	if pb.ctx.Err() == nil {
		return 0, errors.New("capture output is still active")
	}
	pb.mergerWg.Wait()
	var records uint64
	if pb.mergedCh == nil {
		return 0, nil
	}
	for pkt := range pb.mergedCh {
		pkt.ReleaseForwardingPayload()
		// Abandoning predecessors is not synchronous consumer completion.
		// Buffer cancellation releases the waiter; never acknowledge its marker.
		if pkt.drainBarrier == nil {
			records++
		}
	}
	return records, nil
}
