package capture

import (
	"math"
	"sync/atomic"
)

// BufferObservation separates cumulative producer counts from approximate queue
// gauges. A run-owned observer can accumulate counters across buffer replacement.
type BufferObservation struct {
	Queue                                  PacketBufferSnapshot
	RegularDropped, SIPDropped, SIPDemoted uint64
	RetiredPacketProducts                  uint64
	Saturated                              bool
}

func ObserveBuffer(buffer *PacketBuffer) BufferObservation {
	if buffer == nil {
		return BufferObservation{}
	}
	s := buffer.Snapshot()
	return BufferObservation{Queue: s, RetiredPacketProducts: uint64(s.RetiredPacketProducts), RegularDropped: uint64(s.RegularDropped), SIPDropped: uint64(s.SIPDropped), SIPDemoted: uint64(s.SIPDemoted), Saturated: s.CountersSaturated}
}

// ObserveBufferFor uses a run-owned cumulative observer when one is supplied.
// Legacy/test owners retain their existing per-buffer accounting and do not gain
// a manufactured source epoch.
func ObserveBufferFor(owner any, read func() *PacketBuffer) BufferObservation {
	if observer, ok := owner.(interface {
		ObserveCaptureBuffer(func() *PacketBuffer) BufferObservation
	}); ok {
		return observer.ObserveCaptureBuffer(read)
	}
	if read == nil {
		return BufferObservation{}
	}
	return ObserveBuffer(read())
}

func (pb *PacketBuffer) incrementCounter(value *int64) {
	for {
		old := atomic.LoadInt64(value)
		if old == math.MaxInt64 {
			atomic.StoreUint32(&pb.countersSaturated, 1)
			return
		}
		if atomic.CompareAndSwapInt64(value, old, old+1) {
			return
		}
	}
}

// retirePacket releases one abandoned queue-owned product. Markers have no
// packet ownership and must never be treated as a source loss.
func (pb *PacketBuffer) retirePacket(pkt PacketInfo) {
	pkt.releaseInputPayload()
	pkt.ReleaseForwardingPayload()
	if pkt.drainBarrier == nil {
		pb.incrementCounter(&pb.retired)
	}
}
