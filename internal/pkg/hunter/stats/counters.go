//go:build hunter || all

package stats

import (
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

func (c *Collector) add(value *atomic.Uint64, delta uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(value, delta, &c.counterSaturated)
}

func (c *Collector) sum(values ...uint64) uint64 {
	total, overflow := counterutil.Sum(values...)
	if overflow {
		c.counterSaturated.Store(true)
	}
	return total
}

func (c *Collector) CounterMetadata() (string, bool) {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	return c.counterEpoch, c.counterSaturated.Load()
}

func (c *Collector) MarkCountersSaturated() { c.counterSaturated.Store(true) }

// RecordApplicationFilterVerdict qualifies this source after its first final
// ordinary application-filter decision. A passing verdict can establish zero.
func (c *Collector) RecordApplicationFilterVerdict(rejected bool) {
	if !rejected && c.applicationFilterReported.Load() {
		return
	}
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	c.applicationFilterReported.Store(true)
	if rejected {
		counterutil.Add(&c.applicationFilterRejected, 1, &c.counterSaturated)
	}
}

// EnableSelectionCounters marks a packet producer available for this source.
func (c *Collector) EnableSelectionCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.selectedPacketProductsKnown = true
}

// RecordSelectedPacketProducts counts products in one newly sealed batch.
func (c *Collector) RecordSelectedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	if c.selectedPacketProductsKnown {
		counterutil.Add(&c.selectedPacketProducts, count, &c.counterSaturated)
	}
}

// EnableForwardingPayloadCounters qualifies the stage for the source lifetime.
func (c *Collector) EnableForwardingPayloadCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.forwardingPayloadKnown = true
}

func (c *Collector) RecordForwardingPayloadRefusal() {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.forwardingPayloadRefused, 1, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, 1, &c.counterSaturated)
}

func (c *Collector) RecordForwardingMetadataRefusal(legacyDrop bool) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.forwardingMetadataRefused, 1, &c.counterSaturated)
	if legacyDrop {
		counterutil.Add(&c.packetsDropped, 1, &c.counterSaturated)
	}
}

func (c *Collector) RecordForwardingMetadataEncodingError(legacyDrop bool) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.forwardingMetadataEncodingErrors, 1, &c.counterSaturated)
	if legacyDrop {
		counterutil.Add(&c.packetsDropped, 1, &c.counterSaturated)
	}
}

func (c *Collector) CounterSnapshot() counterutil.Snapshot {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	discardsKnown := c.discardStagesKnown.Load()
	prequeueRefused := c.prequeueBoundaryRefusedPacketProducts.Load()
	s := counterutil.Snapshot{Epoch: c.counterEpoch,
		ApplicationFilterRejectedPacketProducts:           c.applicationFilterRejected.Load(),
		ApplicationFilterRejectedPacketProductsKnown:      c.applicationFilterReported.Load(),
		CaptureQueueDestinationRefusedPacketProducts:      c.captureQueueDestinationRefused.Load(),
		CaptureQueueShutdownRefusedPacketProducts:         c.captureQueueShutdownRefused.Load(),
		CaptureQueueDestinationRefusedPacketProductsKnown: c.captureQueueGateKnown && c.rawDestinationRefusedKnown,
		CaptureQueueShutdownRefusedPacketProductsKnown:    c.captureQueueGateKnown,

		BestEffortDiskShutdownDiscardedUnknownRecords:   c.diskShutdownDiscardedUnknownRecords.Load(),
		BestEffortDiskRetirementDiscardedUnknownRecords: c.diskRetirementDiscardedUnknownRecords.Load(),
		BestEffortDiskRetirementDiscardsKnown:           c.bestEffortDiskRetirementKnown,

		ForwardingRepresentationRefusedPacketProducts:      c.representationRefusedPacketProducts.Load(),
		ForwardingRepresentationRefusedPacketProductsKnown: c.representationRefusedKnown,
		ShutdownDiscardedPacketProducts:                    c.shutdownDiscardedPacketProducts.Load(), ShutdownDiscardedPacketProductsKnown: discardsKnown,
		ManagerRetirementDiscardedPacketProducts: c.managerRetirementDiscardedPacketProducts.Load(), ManagerRetirementDiscardedPacketProductsKnown: discardsKnown,
		BestEffortNoStreamPacketProducts:             c.bestEffortNoStreamPacketProducts.Load(),
		BestEffortEncodingErrorPacketProducts:        c.bestEffortEncodingErrorPacketProducts.Load(),
		BestEffortDiskWriteFailedPacketProducts:      c.diskWriteFailedPacketProducts.Load(),
		BestEffortDiskCapacityRefusedPacketProducts:  c.diskCapacityRefusedPacketProducts.Load(),
		DnsAnalysisLostOriginalRecords:               c.dnsAnalysisLostOriginalRecords.Load(),
		PacketAnalysisLostOriginalRecords:            c.packetAnalysisLostOriginalRecords.Load(),
		DnsAnalysisLostOriginalRecordsKnown:          c.dnsPacketLossKnown,
		PacketAnalysisLostOriginalRecordsKnown:       c.packetAnalysisLossKnown,
		BestEffortDiskReplayDiscardedPacketProducts:  c.diskReplayDiscardedPacketProducts.Load(),
		BestEffortDiskReplayDiscardedUnknownRecords:  c.diskReplayDiscardedUnknownRecords.Load(),
		BestEffortDiskWriteKnown:                     c.bestEffortDiskWriteKnown,
		BestEffortDiskReplayDiscardsKnown:            c.bestEffortDiskReplayKnown,
		ForwardingPayloadRefusedPacketProducts:       c.forwardingPayloadRefused.Load(),
		ForwardingMetadataRefusedPacketProducts:      c.forwardingMetadataRefused.Load(),
		ForwardingPayloadRefusedPacketProductsKnown:  c.forwardingPayloadKnown,
		ForwardingMetadataRefusedPacketProductsKnown: c.forwardingPayloadKnown,
		BestEffortPreSendDropsKnown:                  c.bestEffortSenderKnown,
		BestEffortHandedOffPacketProducts:            c.bestEffortHandedOffPacketProducts.Load(), BestEffortHandedOffPacketProductsKnown: c.bestEffortSenderKnown,
		RawDestinationRefusedPacketProducts:        c.rawDestinationRefusedPacketProducts.Load(),
		RawDestinationRefusedPacketProductsKnown:   c.rawDestinationRefusedKnown,
		SelectedPacketProducts:                     c.selectedPacketProducts.Load(),
		SelectedPacketProductsKnown:                c.selectedPacketProductsKnown,
		CaptureQueueRetired:                        c.captureQueueRetired.Load(),
		SelectionRevalidationRejected:              c.selectionRevalidationRejectedPacketProducts.Load(),
		SendErrorPacketProducts:                    c.sendErrorPacketProducts.Load(),
		ObservedCaptureBoundaryRefusedAttempts:     c.observedCaptureBoundaryRefusedAttempts.Load(),
		PrequeueBoundaryRefusedPacketProducts:      prequeueRefused,
		PrequeueBoundaryRefusedPacketProductsKnown: c.prequeueBoundaryKnown || prequeueRefused != 0,
		QueuedBoundaryRefusedPacketProducts:        c.queuedBoundaryRefusedPacketProducts.Load(),
		Captured:                                   c.packetsCaptured.Load(), Matched: c.packetsMatched.Load(), Forwarded: c.packetsForwarded.Load(),
		PostCaptureDropped: c.packetsDropped.Load(), Retirement: c.retirementDiscards.Load(), QueueRefusals: c.batchQueueRefusedPacketProducts.Load(),
		RegularDropped: c.captureRegular.Load(), SIPDropped: c.captureSIP.Load(), SIPDemoted: c.captureDemoted.Load(),
		AnalysisLoss: c.analysisLosses.Load(), QueueLoss: c.queueLosses.Load(), UnsupportedKindLoss: c.unsupportedKindLosses.Load(), TransportLoss: c.transportLosses.Load(),
		RTPUnresolved: c.rtpOwnershipUnresolved.Load(), RTPAmbiguous: c.rtpOwnershipAmbiguous.Load(), IdentityInheritanceSuppressed: c.identityInheritanceSuppressed.Load(),

		ForwardingMetadataEncodingErrorPacketProducts:      c.forwardingMetadataEncodingErrors.Load(),
		ForwardingMetadataEncodingErrorPacketProductsKnown: c.discardStagesKnown.Load(),
	}
	// Capture losses include regular and SIP lane refusals. Demoted SIP packets
	// stayed in the queue, and retired products have a separate disposition.
	s.CaptureLoss = c.sum(c.captureLosses.Load(), s.RegularDropped, s.SIPDropped)
	s.Dropped = c.sum(s.PostCaptureDropped, s.Retirement, s.RegularDropped, s.SIPDropped)
	s.Saturated = c.counterSaturated.Load()
	return s
}

// ObserveCaptureBuffer accumulates counter deltas, never custody. A replaced
// buffer is sampled once more for its final tail; source owners must quiesce it
// before replacement. At most one old buffer is retained, not a generation map.
// Heartbeat and batch publishers share this observer and cannot double count.
func (c *Collector) ObserveCaptureBuffer(read func() *capture.PacketBuffer) capture.BufferObservation {
	c.captureMu.Lock()
	defer c.captureMu.Unlock()
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	var buffer *capture.PacketBuffer
	if read != nil {
		buffer = read()
	}
	if c.captureBuffer != nil && c.captureBuffer != buffer {
		c.observeBufferLocked(capture.ObserveBuffer(c.captureBuffer))
		c.captureLast = capture.BufferObservation{}
	}
	c.captureBuffer = buffer
	current := capture.ObserveBuffer(buffer)
	if buffer != nil {
		c.observeBufferLocked(current)
	}
	return capture.BufferObservation{Queue: current.Queue, RetiredPacketProducts: c.captureQueueRetired.Load(), RegularDropped: c.captureRegular.Load(), SIPDropped: c.captureSIP.Load(), SIPDemoted: c.captureDemoted.Load(), Saturated: c.counterSaturated.Load()}
}

func (c *Collector) observeBufferLocked(current capture.BufferObservation) {
	if current.Saturated {
		c.counterSaturated.Store(true)
	}
	for _, pair := range []struct {
		current, previous uint64
		total             *atomic.Uint64
	}{
		{current.RegularDropped, c.captureLast.RegularDropped, &c.captureRegular},
		{current.SIPDropped, c.captureLast.SIPDropped, &c.captureSIP},
		{current.SIPDemoted, c.captureLast.SIPDemoted, &c.captureDemoted},
		{current.RetiredPacketProducts, c.captureLast.RetiredPacketProducts, &c.captureQueueRetired},
	} {
		if pair.current >= pair.previous {
			counterutil.Add(pair.total, pair.current-pair.previous, &c.counterSaturated)
		} else {
			// A regressed source cannot make a cumulative total go backwards.
			c.counterSaturated.Store(true)
		}
	}
	c.captureLast = current
}
