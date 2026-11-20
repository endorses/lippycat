//go:build tui || all

package components

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"sync"
)

// DropStats aggregates drop statistics from multiple sources.
// Tracks kernel drops (pcap), application drops (buffer/queue),
// and distributed mode drops (hunter/network).
type DropStats struct {
	mu sync.RWMutex

	// Kernel level (from pcap stats)
	KernelDrops    int64
	KernelReceived int64 // For calculating drop rate

	// Application level
	BufferDrops           int64 // Compatible aggregate of regular and SIP PacketBuffer overflow
	BufferRegularDrops    int64 // Regular-lane PacketBuffer overflow
	BufferSIPDrops        int64 // Protected SIP-lane PacketBuffer overflow
	SIPDemotions          int64 // Priority degradation; explicitly not packet loss
	BufferRegularLength   int
	BufferRegularCapacity int
	BufferSIPLength       int
	BufferSIPCapacity     int
	BufferOutputLength    int
	BufferOutputCapacity  int
	IPv4Defrag            capture.IPv4DefragSnapshot
	IPv6Defrag            capture.IPv6DefragSnapshot
	QueueDrops            int64 // TCP assembler queue full
	FilterDrops           int64 // Filtered out (intentional, not counted in total)

	// Distributed mode
	HunterDrops  int64 // Aggregated from all hunters
	NetworkDrops int64 // gRPC stream drops

	// Local TUI detail-feed loss. These packet-level counters are separate from
	// capture/network loss because exact ingress statistics still include them.
	SampledOutPackets     int64
	BatchQueuePacketDrops int64
	PendingEvictions      int64
	DisplayRetentionRatio int64 // End-to-end valid-ingress retention * 1000
	hasDisplayRetention   bool

	// Total packets for percentage calculations
	TotalPackets int64
}

// NewDropStats creates a new drop statistics aggregator.
func NewDropStats() *DropStats {
	return &DropStats{}
}

// SetKernelStats updates kernel-level drop statistics from pcap.
func (ds *DropStats) SetKernelStats(received, dropped int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.KernelReceived = received
	ds.KernelDrops = dropped
}

// AddBufferDrops adds to the buffer drop counter.
func (ds *DropStats) AddBufferDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.BufferDrops += count
}

// SetBufferDrops sets the buffer drop counter (for absolute values).
func (ds *DropStats) SetBufferDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.BufferDrops = count
}

// SetBufferDropStages sets the named PacketBuffer loss stages and maintains the
// compatible aggregate used by existing health calculations.
func (ds *DropStats) SetBufferDropStages(regular, sip int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.BufferRegularDrops = regular
	ds.BufferSIPDrops = sip
	ds.BufferDrops = regular + sip
}

// SetCaptureBufferPressure records priority degradation and approximate queue
// gauges. SIP demotions are intentionally excluded from all loss aggregates.
func (ds *DropStats) SetCaptureBufferPressure(demotions int64, regularLength, regularCapacity, sipLength, sipCapacity, outputLength, outputCapacity int) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.SIPDemotions = demotions
	ds.BufferRegularLength = regularLength
	ds.BufferRegularCapacity = regularCapacity
	ds.BufferSIPLength = sipLength
	ds.BufferSIPCapacity = sipCapacity
	ds.BufferOutputLength = outputLength
	ds.BufferOutputCapacity = outputCapacity
}

func (ds *DropStats) SetIPv4Defrag(snapshot capture.IPv4DefragSnapshot) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.IPv4Defrag = snapshot
}

// SetIPv6Defrag replaces the cumulative shared-pool snapshot. Fragment attempts
// and expired datagrams are diagnostics, not additional dropped raw packets.
func (ds *DropStats) SetIPv6Defrag(snapshot capture.IPv6DefragSnapshot) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.IPv6Defrag = snapshot
}

// AddQueueDrops adds to the queue drop counter.
func (ds *DropStats) AddQueueDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.QueueDrops += count
}

// SetQueueDrops sets the queue drop counter.
func (ds *DropStats) SetQueueDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.QueueDrops = count
}

// SetFilterDrops sets the filter drop counter (intentional drops).
func (ds *DropStats) SetFilterDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.FilterDrops = count
}

// SetHunterDrops sets the aggregated hunter drops.
func (ds *DropStats) SetHunterDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.HunterDrops = count
}

// AddHunterDrops adds to the hunter drop counter.
func (ds *DropStats) AddHunterDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.HunterDrops += count
}

// SetNetworkDrops sets the network (gRPC) drop counter.
func (ds *DropStats) SetNetworkDrops(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.NetworkDrops = count
}

// SetTotalPackets sets the total packets for percentage calculations.
func (ds *DropStats) SetTotalPackets(count int64) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.TotalPackets = count
}

// DropSummary contains computed drop statistics.
type DropSummary struct {
	// Availability is distinct from a zero numeric compatibility value.
	KernelDropRateAvailable  bool
	BufferDropRateAvailable  bool
	QueueDropRateAvailable   bool
	HunterDropRateAvailable  bool
	NetworkDropRateAvailable bool
	TotalDropRateAvailable   bool
	KernelDrops              int64
	KernelDropRate           float64
	BufferDrops              int64
	BufferRegularDrops       int64
	BufferSIPDrops           int64
	SIPDemotions             int64
	BufferRegularLength      int
	BufferRegularCapacity    int
	BufferSIPLength          int
	BufferSIPCapacity        int
	BufferOutputLength       int
	BufferOutputCapacity     int
	IPv4Defrag               capture.IPv4DefragSnapshot
	IPv6Defrag               capture.IPv6DefragSnapshot
	BufferDropRate           float64
	QueueDrops               int64
	QueueDropRate            float64
	HunterDrops              int64
	HunterDropRate           float64
	NetworkDrops             int64
	NetworkDropRate          float64
	SampledOutPackets        int64
	BatchQueuePacketDrops    int64
	PendingEvictions         int64
	DisplayDrops             int64
	DisplayRetentionRate     float64
	TotalDrops               int64
	TotalDropRate            float64
	FilterDrops              int64 // Intentional, tracked separately
}

// GetSummary returns a summary of all drop statistics with calculated rates.
func (ds *DropStats) GetSummary() DropSummary {
	ds.mu.RLock()
	defer ds.mu.RUnlock()

	// Preserve the legacy reported-count sum for callers. Stages may overlap
	// and use different populations; this is not unique lost original packets.
	totalDrops := ds.KernelDrops + ds.BufferDrops + ds.QueueDrops + ds.HunterDrops + ds.NetworkDrops

	// Use total packets for rate calculation
	// If no packets, use kernel received as fallback
	base := ds.TotalPackets
	if base == 0 {
		base = ds.KernelReceived
	}

	summary := DropSummary{
		KernelDrops:           ds.KernelDrops,
		BufferDrops:           ds.BufferDrops,
		BufferRegularDrops:    ds.BufferRegularDrops,
		BufferSIPDrops:        ds.BufferSIPDrops,
		SIPDemotions:          ds.SIPDemotions,
		BufferRegularLength:   ds.BufferRegularLength,
		BufferRegularCapacity: ds.BufferRegularCapacity,
		BufferSIPLength:       ds.BufferSIPLength,
		BufferSIPCapacity:     ds.BufferSIPCapacity,
		BufferOutputLength:    ds.BufferOutputLength,
		BufferOutputCapacity:  ds.BufferOutputCapacity,
		IPv4Defrag:            ds.IPv4Defrag,
		IPv6Defrag:            ds.IPv6Defrag,
		QueueDrops:            ds.QueueDrops,
		HunterDrops:           ds.HunterDrops,
		NetworkDrops:          ds.NetworkDrops,
		SampledOutPackets:     ds.SampledOutPackets,
		BatchQueuePacketDrops: ds.BatchQueuePacketDrops,
		PendingEvictions:      ds.PendingEvictions,
		TotalDrops:            totalDrops,
		FilterDrops:           ds.FilterDrops,
	}
	summary.DisplayDrops = ds.SampledOutPackets + ds.BatchQueuePacketDrops + ds.PendingEvictions
	if ds.hasDisplayRetention {
		summary.DisplayRetentionRate = float64(ds.DisplayRetentionRatio) / 10
	} else if ds.TotalPackets > 0 {
		retained := ds.TotalPackets - summary.DisplayDrops
		if retained < 0 {
			retained = 0
		}
		summary.DisplayRetentionRate = float64(retained) / float64(ds.TotalPackets) * 100
	} else {
		summary.DisplayRetentionRate = 100
	}

	// Calculate rates if we have a valid base
	if base > 0 {
		// Cross-stage legacy ratios remain numeric compatibility fields, not
		// measured packet-loss percentages. Their availability flags stay false.
		summary.BufferDropRate = float64(ds.BufferDrops) / float64(base) * 100
		summary.QueueDropRate = float64(ds.QueueDrops) / float64(base) * 100
		summary.HunterDropRate = float64(ds.HunterDrops) / float64(base) * 100
		summary.NetworkDropRate = float64(ds.NetworkDrops) / float64(base) * 100
		summary.TotalDropRate = float64(totalDrops) / float64(base) * 100
	}

	if ds.KernelReceived > 0 && ds.KernelDrops >= 0 {
		summary.KernelDropRate = float64(ds.KernelDrops) / float64(ds.KernelReceived) * 100
		summary.KernelDropRateAvailable = true
	}
	return summary
}

// HasDrops returns true if any drops have been recorded.
func (ds *DropStats) HasDrops() bool {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.KernelDrops > 0 || ds.BufferDrops > 0 || ds.QueueDrops > 0 ||
		ds.HunterDrops > 0 || ds.NetworkDrops > 0 || ds.SampledOutPackets > 0 ||
		ds.BatchQueuePacketDrops > 0 || ds.PendingEvictions > 0
}

// Reset clears all drop statistics.
func (ds *DropStats) Reset() {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	ds.KernelDrops = 0
	ds.KernelReceived = 0
	ds.BufferDrops = 0
	ds.BufferRegularDrops = 0
	ds.BufferSIPDrops = 0
	ds.SIPDemotions = 0
	ds.BufferRegularLength = 0
	ds.BufferRegularCapacity = 0
	ds.BufferSIPLength = 0
	ds.BufferSIPCapacity = 0
	ds.BufferOutputLength = 0
	ds.BufferOutputCapacity = 0
	ds.QueueDrops = 0
	ds.FilterDrops = 0
	ds.HunterDrops = 0
	ds.NetworkDrops = 0
	ds.SampledOutPackets = 0
	ds.BatchQueuePacketDrops = 0
	ds.PendingEvictions = 0
	ds.DisplayRetentionRatio = 0
	ds.hasDisplayRetention = false
	ds.TotalPackets = 0
}

// UpdateFromBridgeStats updates TUI queue pressure from BridgeStatistics.
// PacketBuffer drops are supplied by capture telemetry and must not be
// overwritten with an estimate derived from dropped batches.
func (ds *DropStats) UpdateFromBridgeStats(bs *BridgeStatistics) {
	if bs == nil {
		return
	}

	ds.mu.Lock()
	defer ds.mu.Unlock()

	ds.SampledOutPackets = bs.PacketsSampledOut
	ds.BatchQueuePacketDrops = bs.BatchQueuePacketDrops
	ds.PendingEvictions = bs.PendingPacketEvictions
	ds.DisplayRetentionRatio = bs.DisplayRetentionRatio
	ds.hasDisplayRetention = true

	// Total packets from bridge
	ds.TotalPackets = bs.PacketsReceived
}
