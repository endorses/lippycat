package source

import (
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/data"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// localCounterSnapshot is shared by source status and batch publication. The
// counter barrier excludes native updates while the cumulative observation is
// built. Queue lengths remain approximate instantaneous gauges.
func (s *LocalSource) localCounterSnapshot() Stats {
	st, _ := s.localCounterSnapshotWithQueue()
	return st
}

// localCounterSnapshotWithQueue reports owner availability from the same read
// that supplies the gauges, without changing the established counter barrier.
func (s *LocalSource) localCounterSnapshotWithQueue() (Stats, bool) {
	s.captureTelemetryMu.Lock()
	defer s.captureTelemetryMu.Unlock()
	s.stats.counterMu.Lock()
	defer s.stats.counterMu.Unlock()
	buffer := s.packetBuffer.Load()
	observed := s.observeCaptureLocked(buffer)
	st := s.stats.snapshotLocked()
	if s.forwardingPayloadPool != nil {
		refused := s.stats.forwardingPayloadRefused.Load()
		st.ForwardingPayloadRefusedPacketProducts = &refused
		metadataRefused := s.stats.forwardingMetadataRefused.Load()
		st.ForwardingMetadataRefusedPacketProducts = &metadataRefused
	}
	metadataEncodingErrors := s.stats.forwardingMetadataEncodingErrors.Load()
	st.ForwardingMetadataEncodingErrorPacketProducts = &metadataEncodingErrors
	originalConversions := s.stats.nativeOriginalConversionFailedAttempts.Load()
	st.NativeOriginalConversionFailedAttempts = &originalConversions
	st.SelectedPacketProducts = s.stats.selectedPacketProducts.Load()
	st.SelectedPacketProductsKnown = true
	st.CaptureQueueRetiredPacketProducts = s.stats.captureQueueRetired.Load()
	st.CaptureQueueRetiredPacketProductsKnown = true
	st.CaptureBufferRegularDrops = s.stats.captureRegular.Load()
	st.CaptureBufferSIPDrops = s.stats.captureSIP.Load()
	st.CaptureBufferSIPDemotions = s.stats.captureDemoted.Load()
	st.PacketsDropped = s.stats.sum(st.CaptureBufferRegularDrops, st.CaptureBufferSIPDrops, st.BatchChannelDrops, st.RetirementDiscards)
	st.CountersSaturated = s.stats.countersSaturated.Load()
	st.CaptureBufferRegularLen = uint64(observed.RegularLength)
	st.CaptureBufferRegularCapacity = uint64(observed.RegularCapacity)
	st.CaptureBufferSIPLen = uint64(observed.SIPLength)
	st.CaptureBufferSIPCapacity = uint64(observed.SIPCapacity)
	st.CaptureBufferOutputLen = uint64(observed.OutputLength)
	st.CaptureBufferOutputCapacity = uint64(observed.OutputCapacity)
	st.PacketQueues = packetqueuetelemetry.ToProto(s.packetQueueSnapshot(observed))
	return st, buffer != nil
}

// At most one old buffer is retained; no historical generation map grows with
// policy changes. Capture owners join producers before replacing a buffer.
// Both captureTelemetryMu and stats.counterMu must be held exclusively.
func (s *LocalSource) observeCaptureLocked(buffer *capture.PacketBuffer) capture.PacketBufferSnapshot {
	if s.captureObserved != nil && s.captureObserved != buffer {
		s.accumulateCaptureLocked(capture.ObserveBuffer(s.captureObserved))
		s.captureLast = capture.BufferObservation{}
	}
	s.captureObserved = buffer
	current := capture.ObserveBuffer(buffer)
	if buffer != nil {
		s.accumulateCaptureLocked(current)
	}
	return current.Queue
}

func (s *LocalSource) accumulateCaptureLocked(current capture.BufferObservation) {
	if current.Saturated {
		s.stats.countersSaturated.Store(true)
	}
	for _, pair := range []struct {
		current, previous uint64
		total             *atomic.Uint64
	}{
		{current.RegularDropped, s.captureLast.RegularDropped, &s.stats.captureRegular},
		{current.SIPDropped, s.captureLast.SIPDropped, &s.stats.captureSIP},
		{current.SIPDemoted, s.captureLast.SIPDemoted, &s.stats.captureDemoted},
		{current.RetiredPacketProducts, s.captureLast.RetiredPacketProducts, &s.stats.captureQueueRetired},
	} {
		if pair.current >= pair.previous {
			counterutil.Add(pair.total, pair.current-pair.previous, &s.stats.countersSaturated)
		} else {
			s.stats.countersSaturated.Store(true)
		}
	}
	s.captureLast = current
}

// MarkCountersSaturated carries overflow in a processor's scoped native-source
// projection back to its owner, so later status and batch snapshots stay sticky.
func (s *LocalSource) MarkCountersSaturated() { s.stats.countersSaturated.Store(true) }

// retireCaptureQueuePacket ends ownership before protocol processing. Control
// markers are discarded without acknowledging predecessors that did not run.
func (s *LocalSource) retireCaptureQueuePacket(pkt capture.PacketInfo) {
	pkt.ReleaseForwardingPayload()
	if !pkt.IsDrainBarrier() {
		s.stats.add(&s.stats.captureQueueRetired, 1)
	}
}

func (s *LocalSource) localBatchStats() *data.BatchStats {
	counts, queueAvailable := s.localCounterSnapshotWithQueue()
	usage, usageAvailable := (pipeline.BatchStats{
		CaptureBufferRegularLen: counts.CaptureBufferRegularLen, CaptureBufferRegularCapacity: counts.CaptureBufferRegularCapacity,
		CaptureBufferSIPLen: counts.CaptureBufferSIPLen, CaptureBufferSIPCapacity: counts.CaptureBufferSIPCapacity,
		CaptureBufferOutputLen: counts.CaptureBufferOutputLen, CaptureBufferOutputCapacity: counts.CaptureBufferOutputCapacity,
	}).CaptureBufferUsage()
	usageAvailable = queueAvailable && usageAvailable
	retirementDiscards := counts.RetirementDiscards
	captureQueueRetired := counts.CaptureQueueRetiredPacketProducts
	batchQueueRefusedPacketProducts := counts.BatchQueueRefusedPacketProducts
	selectionRevalidationRejected := counts.SelectionRevalidationRejectedPacketProducts
	queuedBoundaryRefused := counts.QueuedBoundaryRefusedPacketProducts
	saturated := counts.CountersSaturated
	selectedPacketProducts := counts.SelectedPacketProducts
	return &data.BatchStats{
		PacketQueues: packetqueuetelemetry.Clone(counts.PacketQueues),
		CounterEpoch: counts.CounterEpoch, CountersSaturated: &saturated,
		QueueGaugesAvailable: &queueAvailable, BufferUsageAvailable: &usageAvailable, BufferUsage: usage,
		ForwardingMetadataEncodingErrorPacketProducts:   counts.ForwardingMetadataEncodingErrorPacketProducts,
		NativeOriginalConversionFailedAttempts:          counts.NativeOriginalConversionFailedAttempts,
		NativeSipMetadataRetentionRefusedPacketProducts: counts.NativeSIPMetadataRetentionRefusedPacketProducts,
		ApplicationFilterRejectedPacketProducts:         counts.ApplicationFilterRejectedPacketProducts,

		TotalCaptured:                               counts.PacketsCaptured,
		FilteredMatched:                             counts.PacketsForwarded,
		Dropped:                                     counts.PacketsDropped,
		SelectedPacketProducts:                      &selectedPacketProducts,
		CaptureBufferRegularDrops:                   counts.CaptureBufferRegularDrops,
		CaptureBufferSipDrops:                       counts.CaptureBufferSIPDrops,
		CaptureBufferSipDemotions:                   counts.CaptureBufferSIPDemotions,
		ForwardingPayloadRefusedPacketProducts:      counts.ForwardingPayloadRefusedPacketProducts,
		ForwardingMetadataRefusedPacketProducts:     counts.ForwardingMetadataRefusedPacketProducts,
		BatchChannelDrops:                           counts.BatchChannelDrops,
		BatchQueueRefusedPacketProducts:             &batchQueueRefusedPacketProducts,
		SelectionRevalidationRejectedPacketProducts: &selectionRevalidationRejected,
		PrequeueBoundaryRefusedPacketProducts:       counts.PrequeueBoundaryRefusedPacketProducts,
		NativeAnalysisLostOriginalRecords:           counts.NativeAnalysisLostOriginalRecords,
		QueuedBoundaryRefusedPacketProducts:         &queuedBoundaryRefused,
		CaptureQueueRetiredPacketProducts:           &captureQueueRetired,
		ShutdownDiscardedPacketProducts:             counts.ShutdownDiscardedPacketProducts,
		RetirementDiscards:                          &retirementDiscards,
		CaptureBufferRegularLen:                     counts.CaptureBufferRegularLen,
		CaptureBufferRegularCapacity:                counts.CaptureBufferRegularCapacity,
		CaptureBufferSipLen:                         counts.CaptureBufferSIPLen,
		CaptureBufferSipCapacity:                    counts.CaptureBufferSIPCapacity,
		CaptureBufferOutputLen:                      counts.CaptureBufferOutputLen,
		CaptureBufferOutputCapacity:                 counts.CaptureBufferOutputCapacity,
	}
}
