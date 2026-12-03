//go:build hunter || all

package stats

import (
	"crypto/rand"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/admissiontelemetry"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detectortelemetry"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/sysmetrics"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	"google.golang.org/protobuf/proto"
)

// Collector owns cumulative hunter counters with an explicit snapshot barrier.
type Collector struct {
	representationRefusedPacketProducts         atomic.Uint64
	representationRefusedKnown                  bool
	bestEffortHandedOffPacketProducts           atomic.Uint64
	bestEffortNoStreamPacketProducts            atomic.Uint64
	bestEffortEncodingErrorPacketProducts       atomic.Uint64
	bestEffortSenderKnown                       bool
	forwardingPayloadRefused                    atomic.Uint64
	forwardingMetadataRefused                   atomic.Uint64
	forwardingMetadataEncodingErrors            atomic.Uint64
	forwardingPayloadKnown                      bool
	bestEffortDiskWriteKnown                    bool
	diskWriteFailedPacketProducts               atomic.Uint64
	diskCapacityRefusedPacketProducts           atomic.Uint64
	dnsAnalysisLostOriginalRecords              atomic.Uint64
	packetAnalysisLostOriginalRecords           atomic.Uint64
	dnsPacketLossKnown                          bool
	packetAnalysisLossKnown                     bool
	bestEffortDiskReplayKnown                   bool
	diskReplayDiscardedPacketProducts           atomic.Uint64
	diskReplayDiscardedUnknownRecords           atomic.Uint64
	bestEffortDiskRetirementKnown               bool
	diskShutdownDiscardedUnknownRecords         atomic.Uint64
	diskRetirementDiscardedUnknownRecords       atomic.Uint64
	rawDestinationRefusedPacketProducts         atomic.Uint64
	rawDestinationRefusedKnown                  bool
	applicationFilterReported                   atomic.Bool
	applicationFilterRejected                   atomic.Uint64
	captureQueueGateKnown                       bool
	captureQueueDestinationRefused              atomic.Uint64
	captureQueueShutdownRefused                 atomic.Uint64
	selectedPacketProducts                      atomic.Uint64
	selectedPacketProductsKnown                 bool
	holdings                                    *packetqueuetelemetry.HoldingRegistry
	counterEpoch                                string
	counterSaturated                            atomic.Bool
	counterMu                                   sync.RWMutex
	captureMu                                   sync.Mutex
	captureBuffer                               *capture.PacketBuffer
	captureLast                                 capture.BufferObservation
	captureRegular, captureSIP, captureDemoted  atomic.Uint64
	captureQueueRetired                         atomic.Uint64
	eventLossProvider                           atomic.Value // func() *management.EventLossStatus
	tcpDiagnosticsMu                            sync.Mutex
	tcpDiagnostics                              *tcpsipcount.Owner
	tcpDiagnosticsProvider                      atomic.Value // func() tcpsipcount.Snapshot
	fragmentProvider                            atomic.Value // func() *management.FragmentTelemetry
	packetQueueProvider                         atomic.Value // func(*capture.PacketBufferSnapshot) *packetqueuetelemetry.Snapshot
	rawProvider                                 atomic.Value // func() *management.RawPacketStatus
	selectionProvider                           atomic.Value // func() *management.ProcessorSelectionStatus
	admissionProvider                           atomic.Value // stores func() *management.MediaAdmissionStatus
	packetsCaptured, packetsMatched             atomic.Uint64
	packetsForwarded, packetsDropped            atomic.Uint64
	discardStagesKnown                          atomic.Bool
	shutdownDiscardedPacketProducts             atomic.Uint64
	managerRetirementDiscardedPacketProducts    atomic.Uint64
	retirementDiscards                          atomic.Uint64
	batchQueueRefusedPacketProducts             atomic.Uint64
	selectionRevalidationRejectedPacketProducts atomic.Uint64
	sendErrorPacketProducts                     atomic.Uint64
	observedCaptureBoundaryRefusedAttempts      atomic.Uint64
	prequeueBoundaryRefusedPacketProducts       atomic.Uint64
	prequeueBoundaryKnown                       bool
	queuedBoundaryRefusedPacketProducts         atomic.Uint64
	bufferBytes                                 atomic.Uint64
	captureLosses, analysisLosses, queueLosses  atomic.Uint64
	unsupportedKindLosses, transportLosses      atomic.Uint64
	rtpOwnershipUnresolved                      atomic.Uint64
	rtpOwnershipAmbiguous                       atomic.Uint64
	identityInheritanceSuppressed               atomic.Uint64

	// System metrics (CPU/RAM)
	systemMetrics atomic.Value // stores one immutable sysmetrics.Metrics snapshot
}

// New creates a new statistics collector
func New() *Collector {
	c := &Collector{counterEpoch: rand.Text(), holdings: packetqueuetelemetry.NewHoldingRegistry()}
	c.systemMetrics.Store(sysmetrics.Metrics{CPUPercent: -1})
	return c
}

// IncrementCaptured records one original backend record at capture ownership,
// before transformations and queue admission. Derived outputs and retries must
// not call it. The cumulative counter belongs to this collector, not a reader.
func (c *Collector) IncrementCaptured() {
	c.add(&c.packetsCaptured, 1)
}

// IncrementMatched increments the packets matched counter
func (c *Collector) IncrementMatched() {
	c.add(&c.packetsMatched, 1)
}

// IncrementForwarded increments packets by count
func (c *Collector) IncrementForwarded(count uint64) {
	c.add(&c.packetsForwarded, count)
}

// IncrementDropped increments dropped packets by count
func (c *Collector) IncrementDropped(count uint64) {
	c.add(&c.packetsDropped, count)
}

// RecordBatchQueueRefusedPacketProducts counts packet products refused by final
// memory/disk queue admission. Update the legacy aggregate and its subset
// within the same source snapshot barrier.
func (c *Collector) RecordBatchQueueRefusedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
	counterutil.Add(&c.batchQueueRefusedPacketProducts, count, &c.counterSaturated)
}

func (c *Collector) GetBatchQueueRefusedPacketProducts() uint64 {
	return c.batchQueueRefusedPacketProducts.Load()
}

// RecordSelectionRevalidationRejectedPacketProducts records queued products
// refused at final selection revalidation. The stage is a nonadditive subset
// of post-capture dropped products; publish both within one snapshot barrier.
// Captured callbacks may include continuing association authority, so this is
// not exclusively a count of ordinary matcher changes.
func (c *Collector) RecordSelectionRevalidationRejectedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.selectionRevalidationRejectedPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

func (c *Collector) GetSelectionRevalidationRejectedPacketProducts() uint64 {
	return c.selectionRevalidationRejectedPacketProducts.Load()
}

// RecordSendErrorPacketProducts records products passed to a whole-message Send
// that returned an error. The remote outcome can be uncertain. This nonadditive
// stage and the existing post-capture dropped aggregate share one source barrier.
func (c *Collector) RecordSendErrorPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.sendErrorPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

func (c *Collector) GetSendErrorPacketProducts() uint64 {
	return c.sendErrorPacketProducts.Load()
}

func (c *Collector) EnableForwardingRepresentationCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.representationRefusedKnown = true
}

// RecordForwardingRepresentationRefusedPacketProducts counts the whole
// surviving batch rejected locally at best-effort peer compatibility checks.
func (c *Collector) RecordForwardingRepresentationRefusedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.representationRefusedPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

// RecordObservedCaptureBoundaryRefusedAttempts counts refused calls, whose
// retained packet-product cardinality is unknown. Preserve their existing
// legacy dropped increment within the same source snapshot barrier.
func (c *Collector) RecordObservedCaptureBoundaryRefusedAttempts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.observedCaptureBoundaryRefusedAttempts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

func (c *Collector) GetObservedCaptureBoundaryRefusedAttempts() uint64 {
	return c.observedCaptureBoundaryRefusedAttempts.Load()
}

// EnablePrequeueBoundaryCounters marks initial packet admission as available
// for this source, including when no packet products have been refused yet.
func (c *Collector) EnablePrequeueBoundaryCounters() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.prequeueBoundaryKnown = true
}

// RecordPrequeueBoundaryRefusedPacketProducts records concrete envelopes
// refused by capture authority or selection checks before staging. Update
// this subset and the legacy aggregate within one source snapshot barrier.
func (c *Collector) RecordPrequeueBoundaryRefusedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.prequeueBoundaryRefusedPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

func (c *Collector) GetPrequeueBoundaryRefusedPacketProducts() uint64 {
	return c.prequeueBoundaryRefusedPacketProducts.Load()
}

// RecordQueuedBoundaryRefusedPacketProducts records queued envelopes terminally
// refused by captured authority/evidence checks, excluding ordinary selection
// revalidation. A boolean refusal does not identify revocation, expiry or another
// authority cause. This nonadditive subset and the legacy dropped aggregate are
// updated within one source snapshot barrier; original capture-queue products
// retired before protocol processing and refused callback attempts are separate.
func (c *Collector) RecordQueuedBoundaryRefusedPacketProducts(count uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.queuedBoundaryRefusedPacketProducts, count, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, count, &c.counterSaturated)
}

func (c *Collector) GetQueuedBoundaryRefusedPacketProducts() uint64 {
	return c.queuedBoundaryRefusedPacketProducts.Load()
}

// EnableDNSPacketLoss marks a reporting DNS packet owner in this collector epoch.
func (c *Collector) EnableDNSPacketLoss() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.dnsPacketLossKnown = true
}

// RecordDNSPacketAnalysisLoss records one incident and its unpublished original records.
func (c *Collector) RecordDNSPacketAnalysisLoss(originals uint64) {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.dnsPacketLossKnown = true
	counterutil.Add(&c.analysisLosses, 1, &c.counterSaturated)
	counterutil.Add(&c.dnsAnalysisLostOriginalRecords, originals, &c.counterSaturated)
}

// EnablePacketAnalysisLoss marks a reporting HTTP, email or TLS packet owner in this collector epoch.
func (c *Collector) EnablePacketAnalysisLoss() {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.packetAnalysisLossKnown = true
}

// RecordPacketAnalysisLoss records one incident and its unpublished original records.
func (c *Collector) RecordPacketAnalysisLoss(originals uint64) {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.packetAnalysisLossKnown = true
	counterutil.Add(&c.analysisLosses, 1, &c.counterSaturated)
	counterutil.Add(&c.packetAnalysisLostOriginalRecords, originals, &c.counterSaturated)
}

func (c *Collector) IncrementCaptureLoss(count uint64)  { c.add(&c.captureLosses, count) }
func (c *Collector) IncrementAnalysisLoss(count uint64) { c.add(&c.analysisLosses, count) }
func (c *Collector) IncrementQueueLoss(count uint64)    { c.add(&c.queueLosses, count) }
func (c *Collector) IncrementUnsupportedKindLoss(count uint64) {
	c.add(&c.unsupportedKindLosses, count)
}
func (c *Collector) IncrementTransportLoss(count uint64) { c.add(&c.transportLosses, count) }

// SetBufferBytes sets the current buffer bytes
func (c *Collector) SetBufferBytes(bytes uint64) {
	c.bufferBytes.Store(bytes)
}

// SetRTPAttribution publishes the VoIP processor's cumulative attribution
// snapshot for legacy providers. Source-owned processors use additive recording
// so a protocol-pass replacement cannot overwrite prior outcomes with zero.
func (c *Collector) SetRTPAttribution(unresolved, ambiguous, inheritanceSuppressed uint64) {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	c.rtpOwnershipUnresolved.Store(unresolved)
	c.rtpOwnershipAmbiguous.Store(ambiguous)
	c.identityInheritanceSuppressed.Store(inheritanceSuppressed)
}

// RecordRTPAttribution records outcome deltas at their source boundary. All
// three values and the sticky source overflow marker share the snapshot barrier.
func (c *Collector) RecordRTPAttribution(unresolved, ambiguous, inheritanceSuppressed uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.rtpOwnershipUnresolved, unresolved, &c.counterSaturated)
	counterutil.Add(&c.rtpOwnershipAmbiguous, ambiguous, &c.counterSaturated)
	counterutil.Add(&c.identityInheritanceSuppressed, inheritanceSuppressed, &c.counterSaturated)
}

// GetCaptured returns packets captured count
func (c *Collector) GetCaptured() uint64 {
	return c.packetsCaptured.Load()
}

// GetMatched returns packets matched count
func (c *Collector) GetMatched() uint64 {
	return c.packetsMatched.Load()
}

// GetForwarded returns packets forwarded count
func (c *Collector) GetForwarded() uint64 {
	return c.packetsForwarded.Load()
}

// GetDropped returns the compatibility post-capture aggregate. Capture-buffer
// losses are added by the capture owner's heartbeat/batch projection.
func (c *Collector) GetDropped() uint64 {
	batch, retirement := c.GetDropCounts()
	total, overflow := counterutil.Sum(batch, retirement)
	if overflow {
		c.counterSaturated.Store(true)
	}
	return total
}

// IncrementRetirementDiscards counts selected packet products abandoned by a
// retiring local producer, independently of legacy delivery/drop accounting.
func (c *Collector) IncrementRetirementDiscards(count uint64) {
	c.add(&c.retirementDiscards, count)
}

// EnablePacketDiscardCounters publishes measured zero once this run owns a packet path.
func (c *Collector) EnablePacketDiscardCounters() {
	c.discardStagesKnown.Store(true)
}

// RecordCustodyDiscard preserves the retirement aggregate for abandoned custody.
func (c *Collector) RecordCustodyDiscard(count uint64, shutdown bool) {
	c.recordPacketDiscard(count, shutdown, &c.retirementDiscards)
}

// RecordRetiredProducerRefusal preserves the historical drop aggregate for a
// concrete product refused before the producer took custody.
func (c *Collector) RecordRetiredProducerRefusal(count uint64, shutdown bool) {
	c.recordPacketDiscard(count, shutdown, &c.packetsDropped)
}

// RecordUnassignedShutdownDiscard counts selected products refused at the
// publication cutoff before staging or reliable custody. These gates have no legacy drop total.
func (c *Collector) RecordUnassignedShutdownDiscard(count uint64) {
	c.recordPacketDiscard(count, true, nil)
}

func (c *Collector) recordPacketDiscard(count uint64, shutdown bool, legacy *atomic.Uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	c.recordPacketDiscardLocked(count, shutdown, legacy)
}

func (c *Collector) recordPacketDiscardLocked(count uint64, shutdown bool, legacy *atomic.Uint64) {
	if count == 0 {
		return
	}
	c.discardStagesKnown.Store(true)
	if legacy != nil {
		counterutil.Add(legacy, count, &c.counterSaturated)
	}
	stage := &c.managerRetirementDiscardedPacketProducts
	if shutdown {
		stage = &c.shutdownDiscardedPacketProducts
	}
	counterutil.Add(stage, count, &c.counterSaturated)
}

func (c *Collector) GetRetirementDiscards() uint64 { return c.retirementDiscards.Load() }

// GetDropCounts samples each stage once. Legacy batch-channel accounting still
// includes preexisting unclassified post-capture rejections, but excludes the
// separately counted retirement stage. This does not impose a global barrier.
func (c *Collector) GetDropCounts() (batchChannelDrops, retirementDiscards uint64) {
	return c.packetsDropped.Load(), c.retirementDiscards.Load()
}

// GetBufferBytes returns current buffer bytes
func (c *Collector) GetBufferBytes() uint64 {
	return c.bufferBytes.Load()
}

// SetSystemMetrics updates the system metrics (CPU/RAM) from sysmetrics collector
func (c *Collector) SetSystemMetrics(m sysmetrics.Metrics) {
	c.systemMetrics.Store(m)
}

// GetSystemMetrics returns the current system metrics
func (c *Collector) GetSystemMetrics() sysmetrics.Metrics {
	return c.systemMetrics.Load().(sysmetrics.Metrics)
}

// GetAll returns all statistics as individual values
func (c *Collector) GetAll() (captured, matched, forwarded, dropped, bufferBytes uint64) {
	c.counterMu.Lock()
	defer c.counterMu.Unlock()
	return c.packetsCaptured.Load(),
		c.packetsMatched.Load(),
		c.packetsForwarded.Load(),
		c.GetDropped(),
		c.bufferBytes.Load()
}

// ToProto converts statistics to protobuf HunterStats message
func (c *Collector) ToProto(activeFilters uint32) *management.HunterStats {
	return c.toProto(activeFilters, nil)
}

func (c *Collector) ToProtoWithCapture(activeFilters uint32, snapshot capture.PacketBufferSnapshot) *management.HunterStats {
	return c.toProto(activeFilters, &snapshot)
}

func (c *Collector) toProto(activeFilters uint32, snapshot *capture.PacketBufferSnapshot) *management.HunterStats {
	metrics := c.GetSystemMetrics()

	admission := disabledMediaAdmissionStatus()
	if provider := c.admissionProvider.Load(); provider != nil {
		admission = provider.(func() *management.MediaAdmissionStatus)()
	}
	var selection *management.ProcessorSelectionStatus
	if provider := c.selectionProvider.Load(); provider != nil {
		selection = provider.(func() *management.ProcessorSelectionStatus)()
	}
	var raw *management.RawPacketStatus
	if provider := c.rawProvider.Load(); provider != nil {
		raw = provider.(func() *management.RawPacketStatus)()
	}
	var eventLoss *management.EventLossStatus
	if provider := c.eventLossProvider.Load(); provider != nil {
		if snapshot := provider.(func() *management.EventLossStatus)(); snapshot != nil {
			eventLoss = proto.Clone(snapshot).(*management.EventLossStatus)
			eventLoss.CollectorEpoch = c.counterEpoch
		}
	}
	var tcp tcpsipcount.Snapshot
	if provider := c.tcpDiagnosticsProvider.Load(); provider != nil {
		tcp = provider.(func() tcpsipcount.Snapshot)()
	}
	var tcpMetadata *management.DiagnosticCounterMetadata
	if tcp.CounterEpoch != "" {
		tcpMetadata = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: tcp.CounterEpoch, CountersSaturated: tcp.CountersSaturated}
	}
	counts := c.CounterSnapshot()
	var fragments *management.FragmentTelemetry
	if provider := c.fragmentProvider.Load(); provider != nil {
		if snapshot := provider.(func() *management.FragmentTelemetry)(); fragmenttelemetry.Valid(snapshot) {
			fragments = proto.Clone(snapshot).(*management.FragmentTelemetry)
		}
	}
	batchDrops, retirementDiscards := counts.PostCaptureDropped, counts.Retirement
	queueRefused := counts.QueueRefusals
	captureRetired := counts.CaptureQueueRetired
	selectionRejected := counts.SelectionRevalidationRejected
	sendErrors := counts.SendErrorPacketProducts
	var representationRefused *uint64
	if counts.ForwardingRepresentationRefusedPacketProductsKnown {
		representationRefused = proto.Uint64(counts.ForwardingRepresentationRefusedPacketProducts)
	}
	observedRefusals := counts.ObservedCaptureBoundaryRefusedAttempts
	var prequeueRefusals *uint64
	if counts.PrequeueBoundaryRefusedPacketProductsKnown {
		prequeueRefusals = proto.Uint64(counts.PrequeueBoundaryRefusedPacketProducts)
	}
	queuedRefusals := counts.QueuedBoundaryRefusedPacketProducts
	var payloadRefused *uint64
	var metadataRefused *uint64
	if counts.ForwardingPayloadRefusedPacketProductsKnown {
		payloadRefused = proto.Uint64(counts.ForwardingPayloadRefusedPacketProducts)
	}
	if counts.ForwardingMetadataRefusedPacketProductsKnown {
		metadataRefused = proto.Uint64(counts.ForwardingMetadataRefusedPacketProducts)
	}
	var metadataEncodingErrors *uint64
	if counts.ForwardingMetadataEncodingErrorPacketProductsKnown {
		metadataEncodingErrors = proto.Uint64(counts.ForwardingMetadataEncodingErrorPacketProducts)
	}
	var diskWriteFailed *uint64
	var diskCapacityRefused *uint64
	var dnsOriginalsLost *uint64
	if counts.DnsAnalysisLostOriginalRecordsKnown {
		dnsOriginalsLost = proto.Uint64(counts.DnsAnalysisLostOriginalRecords)
	}
	var packetOriginalsLost *uint64
	if counts.PacketAnalysisLostOriginalRecordsKnown {
		packetOriginalsLost = proto.Uint64(counts.PacketAnalysisLostOriginalRecords)
	}
	if counts.BestEffortDiskWriteKnown {
		diskWriteFailed = proto.Uint64(counts.BestEffortDiskWriteFailedPacketProducts)
		diskCapacityRefused = proto.Uint64(counts.BestEffortDiskCapacityRefusedPacketProducts)
	}
	var diskReplayProducts, diskReplayUnknown *uint64
	if counts.BestEffortDiskReplayDiscardsKnown {
		diskReplayProducts = proto.Uint64(counts.BestEffortDiskReplayDiscardedPacketProducts)
		diskReplayUnknown = proto.Uint64(counts.BestEffortDiskReplayDiscardedUnknownRecords)
	}
	var diskShutdownUnknown, diskRetirementUnknown *uint64
	if counts.BestEffortDiskRetirementDiscardsKnown {
		diskShutdownUnknown = proto.Uint64(counts.BestEffortDiskShutdownDiscardedUnknownRecords)
		diskRetirementUnknown = proto.Uint64(counts.BestEffortDiskRetirementDiscardedUnknownRecords)
	}
	var noStream, encodingError *uint64
	if counts.BestEffortPreSendDropsKnown {
		noStream = proto.Uint64(counts.BestEffortNoStreamPacketProducts)
		encodingError = proto.Uint64(counts.BestEffortEncodingErrorPacketProducts)
	}
	var handedOff *uint64
	if counts.BestEffortHandedOffPacketProductsKnown {
		handedOff = proto.Uint64(counts.BestEffortHandedOffPacketProducts)
	}
	var appFilterRejected *uint64
	if counts.ApplicationFilterRejectedPacketProductsKnown {
		appFilterRejected = proto.Uint64(counts.ApplicationFilterRejectedPacketProducts)
	}
	var captureQueueDestinationRefused, captureQueueShutdownRefused *uint64
	if counts.CaptureQueueDestinationRefusedPacketProductsKnown {
		captureQueueDestinationRefused = proto.Uint64(counts.CaptureQueueDestinationRefusedPacketProducts)
	}
	if counts.CaptureQueueShutdownRefusedPacketProductsKnown {
		captureQueueShutdownRefused = proto.Uint64(counts.CaptureQueueShutdownRefusedPacketProducts)
	}
	var rawDestinationRefused *uint64
	if counts.RawDestinationRefusedPacketProductsKnown {
		rawDestinationRefused = proto.Uint64(counts.RawDestinationRefusedPacketProducts)
	}
	var shutdownDiscarded, managerDiscarded *uint64
	if counts.ShutdownDiscardedPacketProductsKnown {
		shutdownDiscarded = proto.Uint64(counts.ShutdownDiscardedPacketProducts)
	}
	if counts.ManagerRetirementDiscardedPacketProductsKnown {
		managerDiscarded = proto.Uint64(counts.ManagerRetirementDiscardedPacketProducts)
	}
	var selected *uint64
	if counts.SelectedPacketProductsKnown {
		selected = proto.Uint64(counts.SelectedPacketProducts)
	}
	return &management.HunterStats{
		ForwardingRepresentationRefusedPacketProducts: representationRefused,

		PacketQueues:                                    packetqueuetelemetry.ToProto(c.PacketQueueSnapshot(snapshot)),
		TcpCounters:                                     tcpMetadata,
		TcpEstablishedIdleRetentions:                    tcp.EstablishedIdleRetentions,
		TcpPreRearmDiscardedChunks:                      tcp.PreRearmDiscardedChunks,
		TcpRearmRejectedChunks:                          tcp.RearmRejectedChunks,
		TcpRearmKeepaliveChunks:                         tcp.RearmKeepaliveChunks,
		TcpOrphanControls:                               tcp.OrphanControls,
		TcpAcceptRejectedControls:                       tcp.AcceptRejectedControls,
		TcpReplacementDroppedBytes:                      tcp.ReplacementDroppedBytes,
		Fragments:                                       fragments,
		EventLossStatus:                                 eventLoss,
		RawPackets:                                      raw,
		ProcessorSelection:                              selection,
		RtpEbpf:                                         admission,
		PacketsCaptured:                                 counts.Captured,
		PacketsMatched:                                  counts.Matched,
		PacketsForwarded:                                counts.Forwarded,
		PacketsDropped:                                  counts.Dropped,
		CaptureBufferRegularDrops:                       counts.RegularDropped,
		CaptureBufferSipDrops:                           counts.SIPDropped,
		CaptureBufferSipDemotions:                       counts.SIPDemoted,
		ShutdownDiscardedPacketProducts:                 shutdownDiscarded,
		ManagerRetirementDiscardedPacketProducts:        managerDiscarded,
		RetirementDiscards:                              &retirementDiscards,
		BatchChannelDrops:                               batchDrops,
		BatchQueueRefusedPacketProducts:                 &queueRefused,
		CaptureQueueRetiredPacketProducts:               &captureRetired,
		CaptureQueueDestinationRefusedPacketProducts:    captureQueueDestinationRefused,
		ApplicationFilterRejectedPacketProducts:         appFilterRejected,
		CaptureQueueShutdownRefusedPacketProducts:       captureQueueShutdownRefused,
		SelectionRevalidationRejectedPacketProducts:     &selectionRejected,
		SendErrorPacketProducts:                         &sendErrors,
		ObservedCaptureBoundaryRefusedAttempts:          &observedRefusals,
		PrequeueBoundaryRefusedPacketProducts:           prequeueRefusals,
		QueuedBoundaryRefusedPacketProducts:             &queuedRefusals,
		BestEffortNoStreamPacketProducts:                noStream,
		BestEffortEncodingErrorPacketProducts:           encodingError,
		ForwardingPayloadRefusedPacketProducts:          payloadRefused,
		ForwardingMetadataRefusedPacketProducts:         metadataRefused,
		ForwardingMetadataEncodingErrorPacketProducts:   metadataEncodingErrors,
		BestEffortDiskWriteFailedPacketProducts:         diskWriteFailed,
		BestEffortDiskCapacityRefusedPacketProducts:     diskCapacityRefused,
		DnsAnalysisLostOriginalRecords:                  dnsOriginalsLost,
		PacketAnalysisLostOriginalRecords:               packetOriginalsLost,
		BestEffortDiskReplayDiscardedPacketProducts:     diskReplayProducts,
		BestEffortDiskReplayDiscardedUnknownRecords:     diskReplayUnknown,
		BestEffortDiskShutdownDiscardedUnknownRecords:   diskShutdownUnknown,
		BestEffortDiskRetirementDiscardedUnknownRecords: diskRetirementUnknown,
		BestEffortHandedOffPacketProducts:               handedOff,
		RawDestinationRefusedPacketProducts:             rawDestinationRefused,
		SelectedPacketProducts:                          selected,
		BufferBytes:                                     c.bufferBytes.Load(),
		ActiveFilters:                                   activeFilters,
		CpuPercent:                                      float32(metrics.CPUPercent),
		CpuCapacityCores:                                metrics.CPUCapacityCores,
		MetricsSampleTimeNs:                             metrics.SampleTimeNS,
		MemoryRssBytes:                                  metrics.MemoryRSSBytes,
		MemoryLimitBytes:                                metrics.MemoryLimitBytes,
		MemoryRssAvailable:                              metrics.MemoryRSSAvailable,
		MemoryLimitState:                                management.MemoryLimitState(metrics.MemoryLimitState),
		CaptureLosses:                                   counts.CaptureLoss,
		AnalysisLosses:                                  counts.AnalysisLoss,
		QueueLosses:                                     counts.QueueLoss,
		UnsupportedKindLosses:                           counts.UnsupportedKindLoss,
		TransportLosses:                                 counts.TransportLoss,
		RtpOwnershipUnresolved:                          counts.RTPUnresolved,
		RtpOwnershipAmbiguous:                           counts.RTPAmbiguous,
		IdentityInheritanceSuppressed:                   counts.IdentityInheritanceSuppressed,
		Detector:                                        detectortelemetry.Snapshot(detector.GetDefaultIfInitialized()),
		CounterEpoch:                                    counts.Epoch,
		CountersSaturated:                               proto.Bool(counts.Saturated),
	}
}

// SetFragmentProvider replaces the observational provider for physical-capture
// snapshots. Returning nil preserves unavailable rather than measured zero.
func (c *Collector) SetFragmentProvider(provider func() *management.FragmentTelemetry) {
	if provider == nil {
		provider = func() *management.FragmentTelemetry { return nil }
	}
	c.fragmentProvider.Store(provider)
}

func (c *Collector) SetRawPacketProvider(provider func() *management.RawPacketStatus) {
	c.rawProvider.Store(provider)
}

func (c *Collector) SetProcessorSelectionProvider(provider func() *management.ProcessorSelectionStatus) {
	c.selectionProvider.Store(provider)
}

// SetMediaAdmissionProvider installs a snapshot callback before hunter startup.
func (c *Collector) SetMediaAdmissionProvider(provider mediaadmission.StatusProvider) {
	c.admissionProvider.Store(func() *management.MediaAdmissionStatus {
		if provider == nil {
			return disabledMediaAdmissionStatus()
		}
		return admissiontelemetry.ToProto(provider.Status())
	})
}

// Current hunters publish an explicit disabled state; a missing field remains
// distinguishable as an older peer that does not report admission telemetry.
func disabledMediaAdmissionStatus() *management.MediaAdmissionStatus {
	return admissiontelemetry.ToProto(mediaadmission.Snapshot{
		Scopes: []mediaadmission.ScopeTelemetry{{
			ScopeStatus: mediaadmission.ScopeStatus{State: mediaadmission.StateDisabled},
		}},
	})
}

// SetEventLossProvider installs a read-only owner snapshot. A nil result remains
// unavailable; ToProto copies results so heartbeat consumers cannot mutate owners.
func (c *Collector) SetEventLossProvider(provider func() *management.EventLossStatus) {
	if provider == nil {
		provider = func() *management.EventLossStatus { return nil }
	}
	c.eventLossProvider.Store(provider)
}

// IncrementCaptureQueueRetiredPacketProducts records dequeued capture products
// abandoned before selection. These are not selected forwarding envelopes and
// are intentionally excluded from legacy dropped and retirement aggregates.
func (c *Collector) IncrementCaptureQueueRetiredPacketProducts(n uint64) {
	c.add(&c.captureQueueRetired, n)
}

// RecordDroppedCaptureQueueRetirement preserves the legacy drop at a consumer
// gate that also retires a dequeued, unselected capture product. Both counts
// describe the same refusal and are published under one snapshot barrier.
func (c *Collector) RecordDroppedCaptureQueueRetirement(n uint64) {
	c.counterMu.RLock()
	defer c.counterMu.RUnlock()
	counterutil.Add(&c.captureQueueRetired, n, &c.counterSaturated)
	counterutil.Add(&c.packetsDropped, n, &c.counterSaturated)
}

func (c *Collector) GetCaptureQueueRetiredPacketProducts() uint64 {
	return c.captureQueueRetired.Load()
}
