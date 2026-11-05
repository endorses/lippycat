//go:build hunter || all

package stats

import (
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/admissiontelemetry"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detectortelemetry"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/sysmetrics"
)

// Collector tracks hunter statistics with lock-free atomic operations
type Collector struct {
	rawProvider                                atomic.Value // func() *management.RawPacketStatus
	selectionProvider                          atomic.Value // func() *management.ProcessorSelectionStatus
	admissionProvider                          atomic.Value // stores func() *management.MediaAdmissionStatus
	packetsCaptured, packetsMatched            atomic.Uint64
	packetsForwarded, packetsDropped           atomic.Uint64
	retirementDiscards                         atomic.Uint64
	batchQueueRefusedPacketProducts            atomic.Uint64
	bufferBytes                                atomic.Uint64
	captureLosses, analysisLosses, queueLosses atomic.Uint64
	unsupportedKindLosses, transportLosses     atomic.Uint64
	rtpOwnershipUnresolved                     atomic.Uint64
	rtpOwnershipAmbiguous                      atomic.Uint64
	identityInheritanceSuppressed              atomic.Uint64

	// System metrics (CPU/RAM)
	systemMetrics atomic.Value // stores one immutable sysmetrics.Metrics snapshot
}

// New creates a new statistics collector
func New() *Collector {
	c := &Collector{}
	c.systemMetrics.Store(sysmetrics.Metrics{CPUPercent: -1})
	return c
}

// IncrementCaptured records one original backend record at capture ownership,
// before transformations and queue admission. Derived outputs and retries must
// not call it. The cumulative counter belongs to this collector, not a reader.
func (c *Collector) IncrementCaptured() {
	c.packetsCaptured.Add(1)
}

// IncrementMatched increments the packets matched counter
func (c *Collector) IncrementMatched() {
	c.packetsMatched.Add(1)
}

// IncrementForwarded increments packets by count
func (c *Collector) IncrementForwarded(count uint64) {
	c.packetsForwarded.Add(count)
}

// IncrementDropped increments dropped packets by count
func (c *Collector) IncrementDropped(count uint64) {
	c.packetsDropped.Add(count)
}

// IncrementBatchQueueRefusedPacketProducts counts packet products refused by
// final memory/disk queue admission. It is a subset of the legacy dropped
// aggregate; callers must record that aggregate separately. Saturation prevents
// a long-lived source from wrapping its cumulative queue count.
func (c *Collector) IncrementBatchQueueRefusedPacketProducts(count uint64) {
	for {
		old := c.batchQueueRefusedPacketProducts.Load()
		next := old + count
		if next < old {
			next = ^uint64(0)
		}
		if c.batchQueueRefusedPacketProducts.CompareAndSwap(old, next) {
			return
		}
	}
}

func (c *Collector) GetBatchQueueRefusedPacketProducts() uint64 {
	return c.batchQueueRefusedPacketProducts.Load()
}

func (c *Collector) IncrementCaptureLoss(count uint64)         { c.captureLosses.Add(count) }
func (c *Collector) IncrementAnalysisLoss(count uint64)        { c.analysisLosses.Add(count) }
func (c *Collector) IncrementQueueLoss(count uint64)           { c.queueLosses.Add(count) }
func (c *Collector) IncrementUnsupportedKindLoss(count uint64) { c.unsupportedKindLosses.Add(count) }
func (c *Collector) IncrementTransportLoss(count uint64)       { c.transportLosses.Add(count) }

// SetBufferBytes sets the current buffer bytes
func (c *Collector) SetBufferBytes(bytes uint64) {
	c.bufferBytes.Store(bytes)
}

// SetRTPAttribution publishes the VoIP processor's cumulative attribution
// snapshot for the next heartbeat/status response.
func (c *Collector) SetRTPAttribution(unresolved, ambiguous, inheritanceSuppressed uint64) {
	c.rtpOwnershipUnresolved.Store(unresolved)
	c.rtpOwnershipAmbiguous.Store(ambiguous)
	c.identityInheritanceSuppressed.Store(inheritanceSuppressed)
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
	return batch + retirement
}

// IncrementRetirementDiscards counts selected packet products abandoned by a
// retiring local producer, independently of legacy delivery/drop accounting.
func (c *Collector) IncrementRetirementDiscards(count uint64) {
	c.retirementDiscards.Add(count)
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
	return c.packetsCaptured.Load(),
		c.packetsMatched.Load(),
		c.packetsForwarded.Load(),
		c.GetDropped(),
		c.bufferBytes.Load()
}

// ToProto converts statistics to protobuf HunterStats message
func (c *Collector) ToProto(activeFilters uint32) *management.HunterStats {
	metrics := c.GetSystemMetrics()
	batchDrops, retirementDiscards := c.GetDropCounts()
	queueRefused := c.GetBatchQueueRefusedPacketProducts()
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
	return &management.HunterStats{
		RawPackets:                      raw,
		ProcessorSelection:              selection,
		RtpEbpf:                         admission,
		PacketsCaptured:                 c.packetsCaptured.Load(),
		PacketsMatched:                  c.packetsMatched.Load(),
		PacketsForwarded:                c.packetsForwarded.Load(),
		PacketsDropped:                  batchDrops + retirementDiscards,
		RetirementDiscards:              &retirementDiscards,
		BatchChannelDrops:               batchDrops,
		BatchQueueRefusedPacketProducts: &queueRefused,
		BufferBytes:                     c.bufferBytes.Load(),
		ActiveFilters:                   activeFilters,
		CpuPercent:                      float32(metrics.CPUPercent),
		CpuCapacityCores:                metrics.CPUCapacityCores,
		MetricsSampleTimeNs:             metrics.SampleTimeNS,
		MemoryRssBytes:                  metrics.MemoryRSSBytes,
		MemoryLimitBytes:                metrics.MemoryLimitBytes,
		MemoryRssAvailable:              metrics.MemoryRSSAvailable,
		MemoryLimitState:                management.MemoryLimitState(metrics.MemoryLimitState),
		CaptureLosses:                   c.captureLosses.Load(),
		AnalysisLosses:                  c.analysisLosses.Load(),
		QueueLosses:                     c.queueLosses.Load(),
		UnsupportedKindLosses:           c.unsupportedKindLosses.Load(),
		TransportLosses:                 c.transportLosses.Load(),
		RtpOwnershipUnresolved:          c.rtpOwnershipUnresolved.Load(),
		RtpOwnershipAmbiguous:           c.rtpOwnershipAmbiguous.Load(),
		IdentityInheritanceSuppressed:   c.identityInheritanceSuppressed.Load(),
		Detector:                        detectortelemetry.Snapshot(detector.GetDefaultIfInitialized()),
	}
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
