package source

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
)

func (s *LocalSource) packetQueueSnapshot(observed capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot {
	q := observed.PacketQueueSnapshot()
	if s.forwardingPayloadPool.OwnerEpoch() == "" {
		q.ForwardingPayload = nil
	} else if q.ForwardingPayload == nil || q.ForwardingPayload.OwnerEpoch != s.forwardingPayloadPool.OwnerEpoch() {
		p := s.forwardingPayloadPool.ReservationSnapshot()
		q.ForwardingPayload = &packetqueuetelemetry.ForwardingPayload{OwnerEpoch: p.OwnerEpoch, ReservedBytes: p.ReservedBytes, ByteLimit: p.Limit, BackingBytes: p.BackingBytes, CreditBytes: p.DiskCreditBytes, AllocationGroups: p.AllocationGroups, MetadataBytes: &p.MetadataBytes}
	}
	if s.batches != nil && s.batchQueueEpoch != "" {
		q.BatchQueue = &packetqueuetelemetry.BatchQueue{OwnerEpoch: s.batchQueueEpoch, Len: uint64(len(s.batches)), Capacity: uint64(cap(s.batches))}
	}
	q.Holdings, _ = s.holdingRegistry.Snapshot()
	available := s.holdingRegistry != nil
	q.HoldingsAvailable = &available
	return q
}
