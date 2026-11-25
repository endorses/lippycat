//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
)

// The pool and batch channel belong to the run, independently of capture buffer
// replacement or a currently connected forwarding manager. A supplied capture
// observation is reused by heartbeat/batch publishers instead of resampling it.
func (h *Hunter) packetQueueSnapshot(observed *capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot {
	if observed == nil {
		var value capture.PacketBufferSnapshot
		if h.captureManager != nil {
			if b := h.captureManager.GetPacketBuffer(); b != nil {
				value = b.Snapshot()
			}
		}
		observed = &value
	}
	q := observed.PacketQueueSnapshot()
	if h.forwardingPayloadPool.OwnerEpoch() == "" {
		q.ForwardingPayload = nil
	} else if q.ForwardingPayload == nil || q.ForwardingPayload.OwnerEpoch != h.forwardingPayloadPool.OwnerEpoch() {
		s := h.forwardingPayloadPool.ReservationSnapshot()
		q.ForwardingPayload = &packetqueuetelemetry.ForwardingPayload{OwnerEpoch: s.OwnerEpoch, ReservedBytes: s.ReservedBytes, ByteLimit: s.Limit, BackingBytes: s.BackingBytes, CreditBytes: s.DiskCreditBytes, AllocationGroups: s.AllocationGroups, MetadataBytes: &s.MetadataBytes}
	}
	if h.batchQueue != nil && h.batchQueueEpoch != "" {
		q.BatchQueue = &packetqueuetelemetry.BatchQueue{OwnerEpoch: h.batchQueueEpoch, Len: uint64(len(h.batchQueue)), Capacity: uint64(cap(h.batchQueue))}
	}
	q.Holdings, _ = h.statsCollector.HoldingRegistry().Snapshot()
	available := h.statsCollector.HoldingRegistry() != nil
	q.HoldingsAvailable = &available
	return q
}
