//go:build tui || all

package components

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/tui/components/dashboard"
	"github.com/endorses/lippycat/internal/pkg/tui/responsive"
	"github.com/endorses/lippycat/internal/pkg/tui/themes"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// ClickRegion represents a clickable horizontal region on a specific line.
type ClickRegion struct {
	StartX int // Inclusive start X position
	EndX   int // Exclusive end X position
}

// SubView represents a sub-view within the Statistics tab.
type SubView int

const (
	// SubViewOverview shows the overview dashboard with all sections
	SubViewOverview SubView = iota
	// SubViewDistributed shows distributed mode aggregates
	SubViewDistributed
)

// String returns a human-readable label for the sub-view.
func (sv SubView) String() string {
	switch sv {
	case SubViewOverview:
		return "Overview"
	case SubViewDistributed:
		return "Distributed"
	default:
		return "?"
	}
}

// ShortString returns a short label for the sub-view header.
func (sv SubView) ShortString() string {
	switch sv {
	case SubViewOverview:
		return "Ovw"
	case SubViewDistributed:
		return "Dst"
	default:
		return "?"
	}
}

// Next cycles to the next sub-view.
func (sv SubView) Next() SubView {
	switch sv {
	case SubViewOverview:
		return SubViewDistributed
	case SubViewDistributed:
		return SubViewOverview
	default:
		return SubViewOverview
	}
}

// AllSubViews returns all available sub-views for UI rendering.
func AllSubViews() []SubView {
	return []SubView{
		SubViewOverview,
		SubViewDistributed,
	}
}

// TalkerSection identifies which section in TopTalkers view is selected.
type TalkerSection int

const (
	TalkerSectionSources TalkerSection = iota
	TalkerSectionDestinations
)

// ApplyFilterMsg is sent when a filter should be applied from statistics.
type ApplyFilterMsg struct {
	Filter string // The filter expression to apply (e.g., "host 192.168.1.100")
}

// ExportStatsMsg is sent when statistics should be exported to JSON.
type ExportStatsMsg struct {
	Path    string // Path where JSON was written
	Success bool
	Error   error
}

// HunterContribution represents a hunter's contribution to overall traffic.
type HunterContribution struct {
	PacketQueues                                     *data.PacketQueueTelemetry
	TCPDiagnostics                                   types.TCPDiagnostics
	PacketReceiptCounters                            *management.PacketReceiptCounters
	Fragments                                        *management.FragmentTelemetry
	CounterEpoch                                     string
	CountersSaturated                                *bool
	RawPackets                                       *management.RawPacketStatus
	EventLossStatus                                  *management.EventLossStatus
	ProcessorSelection                               *management.ProcessorSelectionStatus
	Detector                                         *management.DetectorTelemetry
	StatsUnavailable                                 bool
	SourceStatsReported                              *bool
	CaptureLosses                                    uint64
	AnalysisLosses                                   uint64
	QueueLosses                                      uint64
	UnsupportedKindLosses                            uint64
	TransportLosses                                  uint64
	ID                                               string
	Hostname                                         string
	ProcessorAddr                                    string
	Status                                           string // "healthy", "warning", "error"
	PacketsCaptured                                  uint64
	PacketsForwarded                                 uint64
	PacketsDropped                                   uint64
	CaptureBufferRegularDrops                        uint64
	CaptureBufferSIPDrops                            uint64
	CaptureBufferSIPDemotions                        uint64
	SelectionRevalidationRejectedPacketProducts      uint64
	SelectionRevalidationRejectedPacketProductsKnown bool
	SendErrorPacketProducts                          uint64
	SendErrorPacketProductsKnown                     bool
	ObservedCaptureBoundaryRefusedAttempts           uint64
	ObservedCaptureBoundaryRefusedAttemptsKnown      bool
	PrequeueBoundaryRefusedPacketProducts            uint64
	NativeAnalysisLostOriginalRecords                uint64
	NativeAnalysisLostOriginalRecordsKnown           bool
	QueuedBoundaryRefusedPacketProducts              uint64
	BestEffortHandedOffPacketProducts                uint64
	RawDestinationRefusedPacketProducts              uint64
	SelectedPacketProducts                           uint64
	PrequeueBoundaryRefusedPacketProductsKnown       bool
	QueuedBoundaryRefusedPacketProductsKnown         bool
	BestEffortHandedOffPacketProductsKnown           bool
	RawDestinationRefusedPacketProductsKnown         bool
	SelectedPacketProductsKnown                      bool
	BatchQueueRefusedPacketProducts                  uint64
	CaptureQueueRetiredPacketProducts                uint64
	BatchQueueRefusedPacketProductsKnown             bool
	CaptureQueueRetiredPacketProductsKnown           bool
	RetirementDiscards                               uint64
	ShutdownDiscardedPacketProducts                  uint64
	ManagerRetirementDiscardedPacketProducts         uint64
	RetirementDiscardsKnown                          bool // false: unavailable from legacy or absent source statistics
	ShutdownDiscardedPacketProductsKnown             bool // false: unavailable from legacy or absent source statistics
	ManagerRetirementDiscardedPacketProductsKnown    bool // false: unavailable from legacy or absent source statistics
	BatchChannelDrops                                uint64
	CaptureBufferRegularLen                          uint64
	CaptureBufferRegularCapacity                     uint64
	CaptureBufferSIPLen                              uint64
	CaptureBufferSIPCapacity                         uint64
	CaptureBufferOutputLen                           uint64
	CaptureBufferOutputCapacity                      uint64
	DropRate                                         float64 // Legacy reported drops per captured record heuristic.
	DropRateAvailable                                bool
	Contribution                                     float64 // Percentage of total fleet packets
	contributesToFleet                               bool
	CPUPercent                                       float64
	MemoryRSSBytes                                   uint64
	MemoryLimitBytes                                 uint64

	ForwardingRepresentationRefusedPacketProducts        uint64
	BestEffortNoStreamPacketProducts                     uint64
	BestEffortEncodingErrorPacketProducts                uint64
	BestEffortDiskWriteFailedPacketProducts              uint64
	BestEffortDiskCapacityRefusedPacketProducts          uint64
	DnsAnalysisLostOriginalRecords                       uint64
	PacketAnalysisLostOriginalRecords                    uint64
	BestEffortDiskReplayDiscardedPacketProducts          uint64
	ForwardingPayloadRefusedPacketProducts               uint64
	ForwardingMetadataRefusedPacketProducts              uint64
	BestEffortDiskReplayDiscardedUnknownRecords          uint64
	BestEffortDiskShutdownDiscardedUnknownRecords        uint64
	BestEffortDiskRetirementDiscardedUnknownRecords      uint64
	ForwardingRepresentationRefusedPacketProductsKnown   bool // false: unavailable from legacy or absent source statistics
	BestEffortNoStreamPacketProductsKnown                bool // false: unavailable from legacy or absent source statistics
	BestEffortEncodingErrorPacketProductsKnown           bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskWriteFailedPacketProductsKnown         bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskCapacityRefusedPacketProductsKnown     bool // false: unavailable from legacy or absent source statistics
	DnsAnalysisLostOriginalRecordsKnown                  bool // false: unavailable from legacy or absent source statistics
	PacketAnalysisLostOriginalRecordsKnown               bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskReplayDiscardedPacketProductsKnown     bool // false: unavailable from legacy or absent source statistics
	ForwardingPayloadRefusedPacketProductsKnown          bool // false: unavailable from legacy or absent source statistics
	ForwardingMetadataRefusedPacketProductsKnown         bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskReplayDiscardedUnknownRecordsKnown     bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskShutdownDiscardedUnknownRecordsKnown   bool // false: unavailable from legacy or absent source statistics
	BestEffortDiskRetirementDiscardedUnknownRecordsKnown bool // false: unavailable from legacy or absent source statistics

	ForwardingMetadataEncodingErrorPacketProducts        uint64
	NativeOriginalConversionFailedAttempts               uint64
	NativeSIPMetadataRetentionRefusedPacketProducts      uint64
	ApplicationFilterRejectedPacketProducts              uint64
	CaptureQueueDestinationRefusedPacketProducts         uint64
	CaptureQueueShutdownRefusedPacketProducts            uint64
	ForwardingMetadataEncodingErrorPacketProductsKnown   bool
	NativeOriginalConversionFailedAttemptsKnown          bool
	NativeSIPMetadataRetentionRefusedPacketProductsKnown bool
	ApplicationFilterRejectedPacketProductsKnown         bool
	CaptureQueueDestinationRefusedPacketProductsKnown    bool
	CaptureQueueShutdownRefusedPacketProductsKnown       bool
}

// ProcessorSummary represents aggregated stats for a processor.
type ProcessorSummary struct {
	PacketSources         PacketCounterCoverage
	PacketTotalsAvailable bool
	MemoryTotalsAvailable bool
	ProtocolDiagnostics   types.ProtocolDiagnostics
	ForwardingCounters    *management.ForwardingCounters
	PacketWorkCounters    *management.PacketWorkCounters
	RawPacketReceiver     *management.RawPacketReceiverCounters
	PacketBatchReports    *management.PacketBatchReportSet
	Address               string
	ProcessorID           string
	Status                string // "healthy", "warning", "error", "disconnected"
	HunterCount           int
	TotalPackets          uint64
	TotalDropped          uint64
	AvgCPUPercent         float64
	TotalMemoryRSS        uint64
	TotalMemoryLimit      uint64
}

// DistributedStats holds aggregated statistics from distributed nodes.
type DistributedStats struct {
	PacketSources                                            PacketCounterCoverage
	sipDemotionsOverflow                                     bool
	regularInputDrops, sipInputDrops, legacyPostCaptureDrops packetDropCount
	MemoryTotalsAvailable                                    bool
	SIPDemotionsAvailable                                    bool
	// Fleet overview
	TotalProcessors   int
	HealthyProcessors int
	TotalHunters      int
	HealthyHunters    int
	WarningHunters    int
	ErrorHunters      int

	// Combined throughput
	TotalPacketsCaptured     uint64
	TotalPacketsForwarded    uint64
	TotalPacketsDropped      uint64
	TotalSIPDemotions        uint64
	OverallDropRate          float64 // Reported drops per captured record heuristic, not unique packet loss.
	OverallDropRateAvailable bool
	DropRateSources          int
	PacketTotalsAvailable    bool

	// Resource usage
	FleetCPUPercent              float64 // Average process CPU across sources with usable readings
	FleetCPUSources              int
	FleetMemoryRSS               uint64 // Sum of available RSS readings
	FleetMemorySources           int
	FleetMemoryLimit             uint64  // Sum of positive finite limits with matching RSS readings
	FleetMemoryPercent           float64 // Memory pressure across matching RSS/limit pairs
	FleetMemoryPressureAvailable bool
	FleetFiniteMemorySources     int

	// Per-hunter contributions (sorted by packets captured, descending)
	HunterContributions []HunterContribution

	// Per-processor summaries
	ProcessorSummaries []ProcessorSummary

	// Last update timestamp
	LastUpdate time.Time
}

// NewDistributedStats creates an empty DistributedStats instance.
func NewDistributedStats() *DistributedStats {
	return &DistributedStats{
		HunterContributions: make([]HunterContribution, 0),
		ProcessorSummaries:  make([]ProcessorSummary, 0),
		LastUpdate:          time.Now(),
	}
}

// Statistics holds aggregated packet statistics
// Uses bounded counters to prevent unbounded memory growth
// Note: int64 counters ensure consistent behavior across 32-bit and 64-bit platforms
// and prevent overflow for long-running capture sessions.
type Statistics struct {
	ProtocolCounts *BoundedCounter // Protocol -> packet count (max 1000)
	SourceCounts   *BoundedCounter // Source IP -> packet count (max 10000)
	DestCounts     *BoundedCounter // Dest IP -> packet count (max 10000)
	TotalBytes     int64
	TotalPackets   int64
	MinPacketSize  int
	MaxPacketSize  int
}

// BridgeStatistics holds packet bridge statistics for diagnostics.
// These stats help identify backpressure issues where the TUI can't keep up
// with packet ingestion rate.
type BridgeStatistics struct {
	TCPDiagnostics               types.TCPDiagnostics
	PacketsReceived              int64 // Total packets received from capture
	PacketsDisplayed             int64 // Deprecated compatibility alias for PacketsDelivered
	InvalidEnvelopes             int64 // Invalid envelopes rejected before ingress acceptance
	PacketsSampledOut            int64 // Valid ingress packets omitted from the detail feed
	BatchQueuePacketDrops        int64 // Detail packets lost when the bridge batch queue is full
	PendingPacketEvictions       int64 // Detail packets evicted from the live pending buffer
	PacketsDelivered             int64 // Detail packets delivered to the model/list
	DisplayRetentionRatio        int64 // End-to-end detail retention * 1000 (1000 = 100%)
	BatchesSent                  int64 // Batches successfully queued for TUI
	BatchesDropped               int64 // Batches dropped due to TUI backpressure
	QueueDepth                   int64 // Current batch queue depth
	MaxQueueDepth                int64 // Peak queue depth seen
	SamplingRatio                int64 // Current sampling ratio * 1000 (1000 = 100%)
	RecentDropRate               int64 // Recent drop rate * 1000 (last 5s, for throttling)
	Running                      int32 // 1 if bridge is running, 0 if stopped
	CaptureComplete              int32 // 1 if capture completed successfully (offline mode), 0 otherwise
	ReassemblyDiscontinuities    int64
	ReassemblyMissingBytes       int64
	PostReassemblyDroppedChunks  int64
	PostReassemblyDroppedBytes   int64
	ParserFramingDiscontinuities int64
	RecoveryFailures             int64
}

// RetentionRatio returns end-to-end detail retention on a 0..1 scale. The
// cumulative counts are authoritative; the scaled field is retained so bridge
// snapshots can publish a precomputed value without floating-point atomics.
func (bs *BridgeStatistics) RetentionRatio() float64 {
	if bs == nil {
		return 1
	}
	validIngress := bs.PacketsReceived - bs.InvalidEnvelopes
	if validIngress <= 0 {
		return 1
	}
	delivered := bs.PacketsDelivered
	if delivered == 0 && bs.PacketsDisplayed > 0 {
		delivered = bs.PacketsDisplayed
	}
	ratio := float64(delivered) / float64(validIngress)
	if ratio < 0 {
		return 0
	}
	if ratio > 1 {
		return 1
	}
	return ratio
}

func (bs *BridgeStatistics) deliveredPackets() int64 {
	if bs.PacketsDelivered == 0 && bs.PacketsDisplayed > 0 {
		return bs.PacketsDisplayed
	}
	return bs.PacketsDelivered
}

// StatisticsView displays statistics
type StatisticsView struct {
	viewport                viewport.Model
	scrollbarDrag           scrollbarDrag
	width                   int
	displayWidth            int
	height                  int
	theme                   themes.Theme
	stats                   *Statistics
	offlineAnalysisPending  bool
	offlineGlobal           *offline.Statistics
	offlineMatching         *offline.Statistics
	offlineMatchingRevision offline.AnalysisRevision
	offlineCachedRows       int
	offlineResources        offline.ResourceUsage
	bridgeStats             *BridgeStatistics
	ready                   bool
	dirty                   bool      // Content needs re-render
	lastRender              time.Time // Last time content was rendered
	isVisible               bool      // Tab is currently visible

	// Phase 1: Core infrastructure
	rateTracker *RateTracker // Time-series rate sampling
	dropStats   *DropStats   // Aggregated drop statistics
	startTime   time.Time    // Session start time

	// Phase 2: Visualization components
	queueBar        *UtilizationBar  // Queue depth progress bar
	healthIndicator *HealthIndicator // Health status indicator

	// Phase 3: Interactivity
	currentSubView  SubView       // Current sub-view being displayed
	talkerSection   TalkerSection // Which section in TopTalkers is active
	selectedIndex   int           // Selected item index in TopTalkers
	maxTalkersShown int           // Number of top talkers to show (default 10)

	// Phase 4: Distributed mode
	distributedStats      *DistributedStats // Aggregated distributed fleet statistics
	pendingHunters        []HunterInfo
	pendingProcessors     []ProcessorInfo
	distributedDirty      bool
	distributedUpdateTime time.Time

	// Phase 5: Protocol-specific stats
	tlsObservationsComplete bool
	tlsObservations         TLSObservationStats
	protocolRegistry        *ProtocolStatsRegistry // Registry of protocol stats providers
	voipProvider            *VoIPStatsProvider     // VoIP-specific stats provider
	selectedProtocol        string                 // Currently selected protocol filter
	pendingCalls            []Call
	pendingActiveCalls      int
	voipDirty               bool

	// Phase 6: TUI process metrics
	cpuTracker *CPUTracker // CPU usage history for sparkline
	tuiMetrics *TUIMetrics // Current TUI process metrics

	// Click regions for mouse interaction
	subViewRegions []ClickRegion // Click regions for sub-view buttons (line 0)
}

// TUIMetrics holds the current TUI process resource usage.
type TUIMetrics struct {
	CPUPercent     float64 // CPU usage as percentage (0-100, -1 if unavailable)
	MemoryRSSBytes uint64  // Resident set size in bytes
}

// NewStatisticsView creates a new statistics view
func NewStatisticsView() StatisticsView {
	// Create protocol stats registry and register providers
	registry := NewProtocolStatsRegistry()
	voipProvider := NewVoIPStatsProvider()
	registry.Register(voipProvider)

	return StatisticsView{
		width:            80,
		height:           20,
		theme:            themes.Solarized(),
		stats:            nil,
		ready:            false,
		rateTracker:      DefaultRateTracker(),
		dropStats:        NewDropStats(),
		startTime:        time.Now(),
		queueBar:         NewUtilizationBar(30),
		healthIndicator:  NewHealthIndicator(),
		currentSubView:   SubViewOverview,
		talkerSection:    TalkerSectionSources,
		selectedIndex:    0,
		maxTalkersShown:  10,
		distributedStats: NewDistributedStats(),
		protocolRegistry: registry,
		voipProvider:     voipProvider,
		selectedProtocol: "All",
		cpuTracker:       DefaultCPUTracker(),
		tuiMetrics:       &TUIMetrics{CPUPercent: -1},
	}
}

// SetTheme updates the theme
func (s *StatisticsView) SetTheme(theme themes.Theme) {
	if s.theme != theme {
		s.dirty = true
	}
	s.theme = theme
	if s.queueBar != nil {
		s.queueBar.SetTheme(theme)
	}
	if s.healthIndicator != nil {
		s.healthIndicator.SetTheme(theme)
	}
	if s.protocolRegistry != nil {
		s.protocolRegistry.SetTheme(theme)
	}
}

// SetSize sets the display size
func (s *StatisticsView) SetSize(width, height int) {
	contentWidth := max(1, width-1)
	if s.width != contentWidth {
		s.dirty = true
		s.lastRender = time.Time{}
	}
	s.width = contentWidth
	s.displayWidth = width
	s.height = height

	// Resize trackers to match content width for sparklines
	// For wide layout (>=120): contentWidth = (width - 2) / 2 - 2 (card padding)
	// For narrow layout: use width - 4 (border + padding)
	var targetCapacity int
	if s.width >= 120 {
		targetCapacity = (s.width-2)/2 - 2
	} else {
		targetCapacity = s.width - 4
	}
	if targetCapacity < 60 {
		targetCapacity = 60 // minimum capacity
	}
	if s.cpuTracker != nil {
		s.cpuTracker.Resize(targetCapacity)
	}
	if s.rateTracker != nil {
		s.rateTracker.Resize(targetCapacity)
	}
	if s.voipProvider != nil {
		s.voipProvider.ResizeTracker(targetCapacity)
	}

	if !s.ready {
		s.viewport = viewport.New(s.width, height)
		s.ready = true
	} else {
		s.viewport.Width = s.width
		s.viewport.Height = height
	}
}

// SetStatistics updates the statistics data
func (s *StatisticsView) SetStatistics(stats *Statistics) {
	s.stats = stats
	s.dirty = true // Mark for lazy re-render
}

func (s *StatisticsView) protocolDistributionTitle() string {
	return "🔌 Protocol Distribution"
}

// SetBridgeStats updates the bridge statistics data
func (s *StatisticsView) SetBridgeStats(bridgeStats *BridgeStatistics) {
	if bridgeStats != nil {
		copy := *bridgeStats
		copy.TCPDiagnostics = bridgeStats.TCPDiagnostics.Clone()
		bridgeStats = &copy
	}
	s.bridgeStats = bridgeStats
	if s.dropStats != nil {
		s.dropStats.UpdateFromBridgeStats(bridgeStats)
	}
	s.dirty = true // Mark for lazy re-render
}

// SetVisible marks whether the statistics tab is currently visible
func (s *StatisticsView) SetVisible(visible bool) {
	if visible && !s.isVisible {
		s.dirty = true
		s.lastRender = time.Time{} // Catch up immediately on entry.
	}
	s.isVisible = visible
}

// RecordRates records rate samples based on current statistics.
// Should be called periodically (e.g., every second) from the TUI update loop.
func (s *StatisticsView) RecordRates() {
	if s.stats == nil || s.rateTracker == nil {
		return
	}
	s.rateTracker.Record(s.stats.TotalPackets, s.stats.TotalBytes)
}

// UpdateTUIMetrics updates the TUI process resource metrics.
// Should be called periodically (e.g., every second) with metrics from sysmetrics.Collector.
func (s *StatisticsView) UpdateTUIMetrics(cpuPercent float64, memoryRSSBytes uint64) {
	if s.tuiMetrics == nil {
		s.tuiMetrics = &TUIMetrics{CPUPercent: -1}
	}
	s.tuiMetrics.CPUPercent = cpuPercent
	s.tuiMetrics.MemoryRSSBytes = memoryRSSBytes

	// Record CPU sample for sparkline
	if s.cpuTracker != nil {
		s.cpuTracker.Record(cpuPercent)
	}

	// Record active call sample for VoIP sparkline (synchronized with CPU)
	if s.voipProvider != nil && s.voipProvider.activeCallTracker != nil {
		s.voipProvider.activeCallTracker.Record(s.pendingActiveCalls)
	}

	s.dirty = true
}

// GetTUIMetrics returns the current TUI process metrics.
func (s *StatisticsView) GetTUIMetrics() *TUIMetrics {
	return s.tuiMetrics
}

// GetRateStats returns current rate statistics.
func (s *StatisticsView) GetRateStats() RateStats {
	if s.rateTracker == nil {
		return RateStats{}
	}
	return s.rateTracker.GetStats()
}

// GetDropStats returns the drop statistics aggregator.
func (s *StatisticsView) GetDropStats() *DropStats {
	return s.dropStats
}

// GetDropSummary returns a summary of drop statistics.
func (s *StatisticsView) GetDropSummary() DropSummary {
	if s.dropStats == nil {
		return DropSummary{}
	}
	return s.dropStats.GetSummary()
}

// UpdateDropsFromBridge updates drop stats from bridge statistics.
func (s *StatisticsView) UpdateDropsFromBridge() {
	if s.dropStats != nil && s.bridgeStats != nil {
		s.dropStats.UpdateFromBridgeStats(s.bridgeStats)
	}
}

// GetDistributedStats returns the distributed fleet statistics.
func (s *StatisticsView) GetDistributedStats() *DistributedStats {
	s.prepareDistributedStats()
	return s.distributedStats
}

// UpdateDistributedStats updates the distributed stats from hunter/processor data.
// This is called when HunterStatusMsg is received.
func (s *StatisticsView) UpdateDistributedStats(hunters []HunterInfo, processors []ProcessorInfo) {
	// Retain one owned snapshot, replacing superseded deliveries. Nested fields
	// unused by statistics are discarded rather than sharing mutable node state.
	s.pendingHunters = statisticsHunterSnapshot(hunters)
	s.pendingProcessors = append([]ProcessorInfo(nil), processors...)
	for i := range s.pendingProcessors {
		s.pendingProcessors[i].ProtocolDiagnostics = processors[i].ProtocolDiagnostics.Clone()
		s.pendingProcessors[i].ForwardingCounters = types.CloneForwardingCounters(processors[i].ForwardingCounters)
		s.pendingProcessors[i].PacketWorkCounters = types.ClonePacketWorkCounters(processors[i].PacketWorkCounters)
		s.pendingProcessors[i].RawPacketReceiver = types.CloneRawPacketReceiverCounters(processors[i].RawPacketReceiver)
		s.pendingProcessors[i].PacketBatchReports = types.ClonePacketBatchReports(processors[i].PacketBatchReports)
		s.pendingProcessors[i].Hunters = statisticsHunterSnapshot(processors[i].Hunters)
		s.pendingProcessors[i].ProcessorPath = nil
		s.pendingProcessors[i].CaptureInterfaces = nil
	}
	s.distributedUpdateTime = time.Now()
	s.distributedDirty = true
	s.dirty = true
}

func statisticsHunterSnapshot(hunters []HunterInfo) []HunterInfo {
	snapshot := types.CloneHunterTelemetrySnapshots(hunters)
	for i := range snapshot {
		if reported := snapshot[i].SourceStatsReported; reported != nil {
			value := *reported
			snapshot[i].SourceStatsReported = &value
		}
		snapshot[i].MediaAdmission = nil
		snapshot[i].Capabilities = nil
		snapshot[i].Interfaces = nil
	}
	return snapshot
}

func (s *StatisticsView) prepareDistributedStats() {
	if !s.distributedDirty {
		return
	}
	hunters, processors := s.pendingHunters, s.pendingProcessors
	if s.distributedStats == nil {
		s.distributedStats = NewDistributedStats()
	}

	ds := s.distributedStats
	*ds = DistributedStats{} // Include percentage/average fields when a fleet empties.

	// Reset counters
	ds.TotalProcessors = len(processors)
	ds.HealthyProcessors = 0
	ds.TotalHunters = 0
	ds.HealthyHunters = 0
	ds.WarningHunters = 0
	ds.ErrorHunters = 0
	ds.TotalPacketsCaptured = 0
	ds.TotalPacketsForwarded = 0
	ds.TotalPacketsDropped = 0
	ds.TotalSIPDemotions = 0
	ds.OverallDropRateAvailable = false
	ds.DropRateSources = 0
	var rateCaptured, rateDropped uint64
	rateTotalsValid := true
	var fleetResources hunterResourceTotals

	// Aggregate processor summaries
	ds.ProcessorSummaries = make([]ProcessorSummary, 0, len(processors))
	for _, proc := range processors {
		summary := ProcessorSummary{
			ProtocolDiagnostics: proc.ProtocolDiagnostics.Clone(),
			ForwardingCounters:  types.CloneForwardingCounters(proc.ForwardingCounters),
			PacketWorkCounters:  types.ClonePacketWorkCounters(proc.PacketWorkCounters),
			RawPacketReceiver:   types.CloneRawPacketReceiverCounters(proc.RawPacketReceiver),
			PacketBatchReports:  types.ClonePacketBatchReports(proc.PacketBatchReports),
			Address:             proc.Address,
			ProcessorID:         proc.ProcessorID,
			HunterCount:         len(proc.Hunters),
		}

		// Map processor status
		switch proc.ConnectionState {
		case ProcessorConnectionStateConnected:
			switch proc.Status {
			case 0: // PROCESSOR_HEALTHY
				summary.Status = "healthy"
				ds.HealthyProcessors++
			case 1: // PROCESSOR_WARNING
				summary.Status = "warning"
			case 2: // PROCESSOR_ERROR
				summary.Status = "error"
			default:
				summary.Status = "unknown"
			}
		case ProcessorConnectionStateDisconnected, ProcessorConnectionStateFailed:
			summary.Status = "disconnected"
		case ProcessorConnectionStateConnecting:
			summary.Status = "connecting"
		default:
			summary.Status = "unknown"
		}

		// Aggregate hunter stats for this processor
		var resources hunterResourceTotals
		for _, source := range packetSourceSnapshots(proc.Hunters) {
			if summary.PacketSources.observe(source) {
				hunter := proc.Hunters[source.index]
				summary.PacketSources.add(&summary.TotalPackets, hunter.PacketsCaptured, &summary.PacketSources.CapturedOverflow)
				summary.PacketSources.add(&summary.TotalDropped, hunter.PacketsDropped, &summary.PacketSources.DroppedOverflow)
			}
		}
		for _, hunter := range proc.Hunters {
			resources.add(hunter)
		}
		summary.PacketTotalsAvailable = summary.PacketSources.exact() && !summary.PacketSources.Overflow
		summary.AvgCPUPercent = resources.cpuAverage
		summary.TotalMemoryRSS = resources.rss
		summary.MemoryTotalsAvailable = resources.hasRSS()
		if resources.hasMemoryPressure() {
			summary.TotalMemoryLimit = resources.finiteLimit
		}

		ds.ProcessorSummaries = append(ds.ProcessorSummaries, summary)
	}

	packetSources := packetSourceSnapshots(hunters)
	for _, source := range packetSources {
		if !ds.PacketSources.observe(source) {
			continue
		}
		hunter := hunters[source.index]
		ds.PacketSources.add(&ds.TotalPacketsCaptured, hunter.PacketsCaptured, &ds.PacketSources.CapturedOverflow)
		ds.PacketSources.add(&ds.TotalPacketsForwarded, hunter.PacketsForwarded, &ds.PacketSources.ForwardedOverflow)
		ds.PacketSources.add(&ds.TotalPacketsDropped, hunter.PacketsDropped, &ds.PacketSources.DroppedOverflow)
		ds.regularInputDrops.add(hunter.CaptureBufferRegularDrops)
		ds.sipInputDrops.add(hunter.CaptureBufferSIPDrops)
		ds.legacyPostCaptureDrops.add(hunter.BatchChannelDrops)
		sum, ok := checkedDiagnosticSum(ds.TotalSIPDemotions, hunter.CaptureBufferSIPDemotions)
		ds.TotalSIPDemotions = sum
		ds.sipDemotionsOverflow = ds.sipDemotionsOverflow || !ok
		if hunter.PacketsCaptured > 0 && !source.saturated {
			rateCaptured, ok = checkedDiagnosticSum(rateCaptured, hunter.PacketsCaptured)
			rateTotalsValid = rateTotalsValid && ok
			rateDropped, ok = checkedDiagnosticSum(rateDropped, hunter.PacketsDropped)
			rateTotalsValid = rateTotalsValid && ok
			ds.DropRateSources++
		}
	}

	// Keep the processor-scoped rows for health and source diagnostics.
	ds.HunterContributions = make([]HunterContribution, 0, len(hunters))
	for _, hunter := range hunters {
		ds.TotalHunters++
		fleetResources.add(hunter)

		// Count by status
		var statusStr string
		switch hunter.Status {
		case 0: // HUNTER_HEALTHY
			statusStr = "healthy"
			ds.HealthyHunters++
		case 1: // HUNTER_WARNING
			statusStr = "warning"
			ds.WarningHunters++
		case 2: // HUNTER_ERROR
			statusStr = "error"
			ds.ErrorHunters++
		case 3: // HUNTER_STOPPING
			statusStr = "stopping"
		default:
			statusStr = "unknown"
		}

		var dropRate float64
		rateAvailable := hasPacketSourceStats(&hunter) && hunter.PacketsCaptured > 0 && (hunter.CountersSaturated == nil || !*hunter.CountersSaturated)
		if rateAvailable {
			dropRate = float64(hunter.PacketsDropped) / float64(hunter.PacketsCaptured) * 100
		}

		contrib := HunterContribution{
			TCPDiagnostics:            types.HunterTCPDiagnostics(hunter),
			CounterEpoch:              hunter.CounterEpoch,
			CountersSaturated:         types.CloneOptionalBool(hunter.CountersSaturated),
			RawPackets:                types.CloneHunterRawPacketStatus(hunter.RawPackets),
			EventLossStatus:           types.CloneEventLossStatus(hunter.EventLossStatus),
			PacketReceiptCounters:     types.ClonePacketReceiptCounters(hunter.PacketReceiptCounters),
			Fragments:                 types.CloneFragmentTelemetry(hunter.Fragments),
			PacketQueues:              types.ClonePacketQueueTelemetry(hunter.PacketQueues),
			Detector:                  types.CloneDetectorTelemetry(hunter.Detector),
			StatsUnavailable:          hunter.StatsUnavailable,
			SourceStatsReported:       hunter.SourceStatsReported,
			CaptureLosses:             hunter.CaptureLosses,
			AnalysisLosses:            hunter.AnalysisLosses,
			QueueLosses:               hunter.QueueLosses,
			UnsupportedKindLosses:     hunter.UnsupportedKindLosses,
			TransportLosses:           hunter.TransportLosses,
			ID:                        hunter.ID,
			Hostname:                  hunter.Hostname,
			ProcessorAddr:             hunter.ProcessorAddr,
			Status:                    statusStr,
			ProcessorSelection:        types.CloneProcessorSelection(hunter.ProcessorSelection),
			PacketsCaptured:           hunter.PacketsCaptured,
			PacketsForwarded:          hunter.PacketsForwarded,
			PacketsDropped:            hunter.PacketsDropped,
			CaptureBufferRegularDrops: hunter.CaptureBufferRegularDrops,
			CaptureBufferSIPDrops:     hunter.CaptureBufferSIPDrops,
			CaptureBufferSIPDemotions: hunter.CaptureBufferSIPDemotions,
			BatchChannelDrops:         hunter.BatchChannelDrops,
			SelectionRevalidationRejectedPacketProducts:      hunter.SelectionRevalidationRejectedPacketProducts,
			SelectionRevalidationRejectedPacketProductsKnown: hunter.SelectionRevalidationRejectedPacketProductsKnown,
			SendErrorPacketProducts:                          hunter.SendErrorPacketProducts,
			SendErrorPacketProductsKnown:                     hunter.SendErrorPacketProductsKnown,
			ObservedCaptureBoundaryRefusedAttempts:           hunter.ObservedCaptureBoundaryRefusedAttempts,
			PrequeueBoundaryRefusedPacketProducts:            hunter.PrequeueBoundaryRefusedPacketProducts,
			NativeAnalysisLostOriginalRecords:                hunter.NativeAnalysisLostOriginalRecords,
			NativeAnalysisLostOriginalRecordsKnown:           hunter.NativeAnalysisLostOriginalRecordsKnown,
			QueuedBoundaryRefusedPacketProducts:              hunter.QueuedBoundaryRefusedPacketProducts,
			BestEffortHandedOffPacketProducts:                hunter.BestEffortHandedOffPacketProducts,
			RawDestinationRefusedPacketProducts:              hunter.RawDestinationRefusedPacketProducts,
			SelectedPacketProducts:                           hunter.SelectedPacketProducts,
			ObservedCaptureBoundaryRefusedAttemptsKnown:      hunter.ObservedCaptureBoundaryRefusedAttemptsKnown,
			PrequeueBoundaryRefusedPacketProductsKnown:       hunter.PrequeueBoundaryRefusedPacketProductsKnown,
			QueuedBoundaryRefusedPacketProductsKnown:         hunter.QueuedBoundaryRefusedPacketProductsKnown,
			BestEffortHandedOffPacketProductsKnown:           hunter.BestEffortHandedOffPacketProductsKnown,
			RawDestinationRefusedPacketProductsKnown:         hunter.RawDestinationRefusedPacketProductsKnown,
			SelectedPacketProductsKnown:                      hunter.SelectedPacketProductsKnown,
			BatchQueueRefusedPacketProducts:                  hunter.BatchQueueRefusedPacketProducts,
			CaptureQueueRetiredPacketProducts:                hunter.CaptureQueueRetiredPacketProducts,
			BatchQueueRefusedPacketProductsKnown:             hunter.BatchQueueRefusedPacketProductsKnown,
			CaptureQueueRetiredPacketProductsKnown:           hunter.CaptureQueueRetiredPacketProductsKnown,
			RetirementDiscards:                               hunter.RetirementDiscards,
			ShutdownDiscardedPacketProducts:                  hunter.ShutdownDiscardedPacketProducts,
			ManagerRetirementDiscardedPacketProducts:         hunter.ManagerRetirementDiscardedPacketProducts,
			RetirementDiscardsKnown:                          hunter.RetirementDiscardsKnown,
			ShutdownDiscardedPacketProductsKnown:             hunter.ShutdownDiscardedPacketProductsKnown,
			ManagerRetirementDiscardedPacketProductsKnown:    hunter.ManagerRetirementDiscardedPacketProductsKnown,
			CaptureBufferRegularLen:                          hunter.CaptureBufferRegularLen,
			CaptureBufferRegularCapacity:                     hunter.CaptureBufferRegularCapacity,
			CaptureBufferSIPLen:                              hunter.CaptureBufferSIPLen,
			CaptureBufferSIPCapacity:                         hunter.CaptureBufferSIPCapacity,
			CaptureBufferOutputLen:                           hunter.CaptureBufferOutputLen,
			CaptureBufferOutputCapacity:                      hunter.CaptureBufferOutputCapacity,
			DropRate:                                         dropRate,
			DropRateAvailable:                                rateAvailable,
			CPUPercent:                                       hunter.CPUPercent,
			MemoryRSSBytes:                                   hunter.MemoryRSSBytes,
			MemoryLimitBytes:                                 hunter.MemoryLimitBytes,

			ForwardingRepresentationRefusedPacketProducts:        hunter.ForwardingRepresentationRefusedPacketProducts,
			BestEffortNoStreamPacketProducts:                     hunter.BestEffortNoStreamPacketProducts,
			BestEffortEncodingErrorPacketProducts:                hunter.BestEffortEncodingErrorPacketProducts,
			BestEffortDiskWriteFailedPacketProducts:              hunter.BestEffortDiskWriteFailedPacketProducts,
			BestEffortDiskCapacityRefusedPacketProducts:          hunter.BestEffortDiskCapacityRefusedPacketProducts,
			DnsAnalysisLostOriginalRecords:                       hunter.DnsAnalysisLostOriginalRecords,
			PacketAnalysisLostOriginalRecords:                    hunter.PacketAnalysisLostOriginalRecords,
			BestEffortDiskReplayDiscardedPacketProducts:          hunter.BestEffortDiskReplayDiscardedPacketProducts,
			ForwardingPayloadRefusedPacketProducts:               hunter.ForwardingPayloadRefusedPacketProducts,
			ForwardingMetadataRefusedPacketProducts:              hunter.ForwardingMetadataRefusedPacketProducts,
			BestEffortDiskReplayDiscardedUnknownRecords:          hunter.BestEffortDiskReplayDiscardedUnknownRecords,
			BestEffortDiskShutdownDiscardedUnknownRecords:        hunter.BestEffortDiskShutdownDiscardedUnknownRecords,
			BestEffortDiskRetirementDiscardedUnknownRecords:      hunter.BestEffortDiskRetirementDiscardedUnknownRecords,
			ForwardingRepresentationRefusedPacketProductsKnown:   hunter.ForwardingRepresentationRefusedPacketProductsKnown,
			BestEffortNoStreamPacketProductsKnown:                hunter.BestEffortNoStreamPacketProductsKnown,
			BestEffortEncodingErrorPacketProductsKnown:           hunter.BestEffortEncodingErrorPacketProductsKnown,
			BestEffortDiskWriteFailedPacketProductsKnown:         hunter.BestEffortDiskWriteFailedPacketProductsKnown,
			BestEffortDiskCapacityRefusedPacketProductsKnown:     hunter.BestEffortDiskCapacityRefusedPacketProductsKnown,
			DnsAnalysisLostOriginalRecordsKnown:                  hunter.DnsAnalysisLostOriginalRecordsKnown,
			PacketAnalysisLostOriginalRecordsKnown:               hunter.PacketAnalysisLostOriginalRecordsKnown,
			BestEffortDiskReplayDiscardedPacketProductsKnown:     hunter.BestEffortDiskReplayDiscardedPacketProductsKnown,
			ForwardingPayloadRefusedPacketProductsKnown:          hunter.ForwardingPayloadRefusedPacketProductsKnown,
			ForwardingMetadataRefusedPacketProductsKnown:         hunter.ForwardingMetadataRefusedPacketProductsKnown,
			BestEffortDiskReplayDiscardedUnknownRecordsKnown:     hunter.BestEffortDiskReplayDiscardedUnknownRecordsKnown,
			BestEffortDiskShutdownDiscardedUnknownRecordsKnown:   hunter.BestEffortDiskShutdownDiscardedUnknownRecordsKnown,
			BestEffortDiskRetirementDiscardedUnknownRecordsKnown: hunter.BestEffortDiskRetirementDiscardedUnknownRecordsKnown,

			ForwardingMetadataEncodingErrorPacketProducts:        hunter.ForwardingMetadataEncodingErrorPacketProducts,
			NativeOriginalConversionFailedAttempts:               hunter.NativeOriginalConversionFailedAttempts,
			NativeSIPMetadataRetentionRefusedPacketProducts:      hunter.NativeSIPMetadataRetentionRefusedPacketProducts,
			ApplicationFilterRejectedPacketProducts:              hunter.ApplicationFilterRejectedPacketProducts,
			CaptureQueueDestinationRefusedPacketProducts:         hunter.CaptureQueueDestinationRefusedPacketProducts,
			CaptureQueueShutdownRefusedPacketProducts:            hunter.CaptureQueueShutdownRefusedPacketProducts,
			ForwardingMetadataEncodingErrorPacketProductsKnown:   hunter.ForwardingMetadataEncodingErrorPacketProductsKnown,
			NativeOriginalConversionFailedAttemptsKnown:          hunter.NativeOriginalConversionFailedAttemptsKnown,
			NativeSIPMetadataRetentionRefusedPacketProductsKnown: hunter.NativeSIPMetadataRetentionRefusedPacketProductsKnown,
			ApplicationFilterRejectedPacketProductsKnown:         hunter.ApplicationFilterRejectedPacketProductsKnown,
			CaptureQueueDestinationRefusedPacketProductsKnown:    hunter.CaptureQueueDestinationRefusedPacketProductsKnown,
			CaptureQueueShutdownRefusedPacketProductsKnown:       hunter.CaptureQueueShutdownRefusedPacketProductsKnown,
		}
		ds.HunterContributions = append(ds.HunterContributions, contrib)
	}

	// Calculate contribution percentages
	ds.PacketTotalsAvailable = ds.PacketSources.exact() && !ds.PacketSources.Overflow
	ds.SIPDemotionsAvailable = ds.PacketSources.exact() && !ds.sipDemotionsOverflow
	if ds.PacketSources.exactCaptured() {
		for _, source := range packetSources {
			contribution := &ds.HunterContributions[source.index]
			contribution.contributesToFleet = true
			if ds.TotalPacketsCaptured > 0 {
				contribution.Contribution = float64(contribution.PacketsCaptured) / float64(ds.TotalPacketsCaptured) * 100
			}
		}
	}

	// Sort hunters by packets captured (descending)
	sort.Slice(ds.HunterContributions, func(i, j int) bool {
		return ds.HunterContributions[i].PacketsCaptured > ds.HunterContributions[j].PacketsCaptured
	})

	// Calculate fleet averages
	ds.FleetCPUPercent = fleetResources.cpuAverage
	ds.FleetCPUSources = fleetResources.cpuSamples
	ds.FleetMemoryRSS = fleetResources.rss
	ds.FleetMemorySources = fleetResources.rssSamples
	ds.FleetFiniteMemorySources = fleetResources.finiteSamples
	ds.MemoryTotalsAvailable = fleetResources.hasRSS()
	ds.FleetMemoryPressureAvailable = fleetResources.hasMemoryPressure()
	if ds.FleetMemoryPressureAvailable {
		ds.FleetMemoryLimit = fleetResources.finiteLimit
		ds.FleetMemoryPercent = float64(fleetResources.finiteRSS) / float64(fleetResources.finiteLimit) * 100
	}
	if rateCaptured > 0 && rateTotalsValid {
		ds.OverallDropRate = float64(rateDropped) / float64(rateCaptured) * 100
		ds.OverallDropRateAvailable = true
	}

	ds.LastUpdate = s.distributedUpdateTime
	s.distributedDirty = false
}

// HasDistributedData returns true if there is distributed data available.
func (s *StatisticsView) HasDistributedData() bool {
	if s.distributedDirty {
		return len(s.pendingHunters) > 0 || s.hasReceiverPacketBatchReports() || s.hasProcessorPacketCounters() || s.hasForwardingCounters() || s.hasProtocolDiagnostics()
	}
	return s.distributedStats != nil && s.distributedStats.TotalHunters > 0 || s.hasReceiverPacketBatchReports() || s.hasProcessorPacketCounters() || s.hasForwardingCounters() || s.hasProtocolDiagnostics()
}

// UpdateVoIPCalls updates the VoIP stats provider with current call data.
// This should be called whenever the call list changes.
func (s *StatisticsView) UpdateVoIPCalls(calls []Call) {
	if s.voipProvider != nil {
		s.pendingCalls = make([]Call, len(calls))
		s.pendingActiveCalls = 0
		for i, call := range calls {
			// Retain only metric inputs, without call content or endpoint arrays.
			s.pendingCalls[i] = Call{
				State: call.State, Codec: call.Codec, MOS: call.MOS,
				Jitter: call.Jitter, PacketLoss: call.PacketLoss, Duration: call.Duration,
			}
			if call.State == CallStateActive {
				s.pendingActiveCalls++
			}
		}
		s.voipDirty = true
		s.dirty = true
	}
}

func (s *StatisticsView) prepareVoIPStats() {
	if s.voipDirty && s.voipProvider != nil {
		s.voipProvider.UpdateCalls(s.pendingCalls)
		s.voipDirty = false
	}
}

// SetSelectedProtocol sets the currently selected protocol filter.
func (s *StatisticsView) SetSelectedProtocol(protocolName string) {
	s.selectedProtocol = protocolName
	s.dirty = true
}

// GetSelectedProtocol returns the currently selected protocol filter.
func (s *StatisticsView) GetSelectedProtocol() string {
	return s.selectedProtocol
}

// HasProtocolStats returns true if there are protocol-specific stats to show.
func (s *StatisticsView) HasProtocolStats() bool {
	if s.selectedProtocol == "HTTPS/TLS" {
		return s.tlsObservationsComplete || s.tlsObservations.Rows > 0
	}
	if s.protocolRegistry == nil || s.selectedProtocol == "All" {
		return false
	}
	provider := s.protocolRegistry.Get(s.selectedProtocol)
	if provider == s.voipProvider && s.voipDirty {
		return len(s.pendingCalls) > 0
	}
	return provider != nil && provider.IsActive()
}

// GetSubView returns the current sub-view.
func (s *StatisticsView) GetSubView() SubView {
	return s.currentSubView
}

// SetSubView sets the current sub-view.
func (s *StatisticsView) SetSubView(sv SubView) {
	s.currentSubView = sv
	s.dirty = true
	// Reset selection when changing sub-views
	s.selectedIndex = 0
}

// CycleSubView advances to the next sub-view.
func (s *StatisticsView) CycleSubView() SubView {
	s.currentSubView = s.currentSubView.Next()
	s.dirty = true
	// Reset selection when changing sub-views
	s.selectedIndex = 0
	return s.currentSubView
}

// GetTalkerSection returns the current talker section.
func (s *StatisticsView) GetTalkerSection() TalkerSection {
	return s.talkerSection
}

// ToggleTalkerSection toggles between sources and destinations.
func (s *StatisticsView) ToggleTalkerSection() {
	if s.talkerSection == TalkerSectionSources {
		s.talkerSection = TalkerSectionDestinations
	} else {
		s.talkerSection = TalkerSectionSources
	}
	s.selectedIndex = 0
	s.dirty = true
}

// GetSelectedIndex returns the currently selected index in TopTalkers view.
func (s *StatisticsView) GetSelectedIndex() int {
	return s.selectedIndex
}

// MoveSelectionUp moves the selection up in TopTalkers view.
func (s *StatisticsView) MoveSelectionUp() {
	if s.selectedIndex > 0 {
		s.selectedIndex--
		s.dirty = true
	}
}

// MoveSelectionDown moves the selection down in TopTalkers view.
func (s *StatisticsView) MoveSelectionDown() {
	maxIndex := s.maxTalkersShown - 1
	if s.selectedIndex < maxIndex {
		s.selectedIndex++
		s.dirty = true
	}
}

// GetSelectedFilter returns the filter expression for the currently selected talker.
// Returns empty string if no valid selection.
func (s *StatisticsView) GetSelectedFilter() string {
	// TopTalkers view has been removed
	return ""
}

// ExportJSON exports statistics to JSON format.
func (s *StatisticsView) ExportJSON() ([]byte, error) {
	if s.stats == nil {
		return nil, fmt.Errorf("no statistics available")
	}

	rateStats := s.GetRateStats()
	dropSummary := s.GetDropSummary()

	export := struct {
		Timestamp    string `json:"timestamp"`
		SessionStart string `json:"session_start"`

		Overview struct {
			TotalPackets  int64  `json:"total_packets"`
			TotalBytes    int64  `json:"total_bytes"`
			AvgPacketSize int64  `json:"avg_packet_size"`
			MinPacketSize int    `json:"min_packet_size"`
			MaxPacketSize int    `json:"max_packet_size"`
			Duration      string `json:"duration"`
		} `json:"overview"`

		TrafficRate struct {
			CurrentPacketsPerSec float64 `json:"current_packets_per_sec"`
			CurrentBytesPerSec   float64 `json:"current_bytes_per_sec"`
			AvgPacketsPerSec     float64 `json:"avg_packets_per_sec"`
			AvgBytesPerSec       float64 `json:"avg_bytes_per_sec"`
			PeakPacketsPerSec    float64 `json:"peak_packets_per_sec"`
			PeakBytesPerSec      float64 `json:"peak_bytes_per_sec"`
		} `json:"traffic_rate"`

		Drops struct {
			TotalDrops             int64   `json:"total_drops"`
			TotalDropRate          float64 `json:"total_drop_rate"`
			TotalDropRateAvailable bool    `json:"total_drop_rate_available"`
			Definition             string  `json:"definition"`
			Kernel                 int64   `json:"kernel_reported_drops"`
			Buffer                 int64   `json:"buffer_reported_drops"`
			Queue                  int64   `json:"queue_reported_drops"`
			Hunter                 int64   `json:"hunter_reported_drops"`
			Network                int64   `json:"network_reported_drops"`
		} `json:"drops"`

		Protocols []struct {
			Name       string  `json:"name"`
			Count      int64   `json:"count"`
			Percentage float64 `json:"percentage"`
		} `json:"protocols"`

		TopSources []struct {
			IP    string `json:"ip"`
			Count int64  `json:"count"`
		} `json:"top_sources"`

		TopDestinations []struct {
			IP    string `json:"ip"`
			Count int64  `json:"count"`
		} `json:"top_destinations"`
	}{
		Timestamp:    time.Now().Format(time.RFC3339),
		SessionStart: s.startTime.Format(time.RFC3339),
	}

	// Overview
	export.Overview.TotalPackets = s.stats.TotalPackets
	export.Overview.TotalBytes = s.stats.TotalBytes
	if s.stats.TotalPackets > 0 {
		export.Overview.AvgPacketSize = s.stats.TotalBytes / s.stats.TotalPackets
	}
	export.Overview.MinPacketSize = s.stats.MinPacketSize
	export.Overview.MaxPacketSize = s.stats.MaxPacketSize
	export.Overview.Duration = formatDuration(time.Since(s.startTime))

	// Traffic rate
	export.TrafficRate.CurrentPacketsPerSec = rateStats.CurrentPacketsPerSec
	export.TrafficRate.CurrentBytesPerSec = rateStats.CurrentBytesPerSec
	export.TrafficRate.AvgPacketsPerSec = rateStats.AvgPacketsPerSec
	export.TrafficRate.AvgBytesPerSec = rateStats.AvgBytesPerSec
	export.TrafficRate.PeakPacketsPerSec = rateStats.PeakPacketsPerSec
	export.TrafficRate.PeakBytesPerSec = rateStats.PeakBytesPerSec

	// Drops
	export.Drops.TotalDrops = dropSummary.TotalDrops
	export.Drops.TotalDropRate = dropSummary.TotalDropRate
	export.Drops.TotalDropRateAvailable = dropSummary.TotalDropRateAvailable
	export.Drops.Definition = "legacy cross-stage reported-count sum; overlapping populations, not unique packet loss; aggregate percentage unavailable"
	export.Drops.Kernel, export.Drops.Buffer, export.Drops.Queue, export.Drops.Hunter, export.Drops.Network = dropSummary.KernelDrops, dropSummary.BufferDrops, dropSummary.QueueDrops, dropSummary.HunterDrops, dropSummary.NetworkDrops

	// Protocols
	for _, p := range s.stats.ProtocolCounts.GetTopN(20) {
		var pct float64
		if s.stats.TotalPackets > 0 {
			pct = float64(p.Count) / float64(s.stats.TotalPackets) * 100
		}
		export.Protocols = append(export.Protocols, struct {
			Name       string  `json:"name"`
			Count      int64   `json:"count"`
			Percentage float64 `json:"percentage"`
		}{Name: p.Key, Count: p.Count, Percentage: pct})
	}

	// Top sources
	for _, src := range s.stats.SourceCounts.GetTopN(20) {
		export.TopSources = append(export.TopSources, struct {
			IP    string `json:"ip"`
			Count int64  `json:"count"`
		}{IP: src.Key, Count: src.Count})
	}

	// Top destinations
	for _, dst := range s.stats.DestCounts.GetTopN(20) {
		export.TopDestinations = append(export.TopDestinations, struct {
			IP    string `json:"ip"`
			Count int64  `json:"count"`
		}{IP: dst.Key, Count: dst.Count})
	}

	return json.MarshalIndent(export, "", "  ")
}

// Update handles viewport messages for scrolling and mouse clicks
func (s *StatisticsView) Update(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case tea.MouseMsg:
		if offset, handled := handleScrollbarMouse(msg, s.displayWidth-1, 5, s.viewport.TotalLineCount(), s.viewport.Height, s.viewport.YOffset, s.viewport.Height, &s.scrollbarDrag); handled {
			s.viewport.SetYOffset(offset)
			return nil
		}
		// Handle mouse clicks for sub-view and time window selection
		if msg.Button == tea.MouseButtonLeft && msg.Action == tea.MouseActionPress {
			// Content starts at Y=5 (header=2 + tabs=3)
			relativeY := msg.Y - 5

			// Account for viewport scroll offset
			contentY := relativeY + s.viewport.YOffset

			// Line 0: Sub-view header
			if contentY == 0 {
				for i, region := range s.subViewRegions {
					if msg.X >= region.StartX && msg.X < region.EndX {
						allViews := AllSubViews()
						if i < len(allViews) {
							s.currentSubView = allViews[i]
							s.dirty = true
						}
						return nil
					}
				}
			}

		}
	}

	var cmd tea.Cmd
	s.viewport, cmd = s.viewport.Update(msg)
	return cmd
}

// PreparePresentation refreshes derived metrics and rendered content for a visible
// statistics view. Pass true for immediate user interactions; periodic refreshes
// retain the existing 500 ms presentation cadence.
func (s *StatisticsView) PreparePresentation(force ...bool) {
	immediate := len(force) > 0 && force[0]
	if !immediate && !s.lastRender.IsZero() && time.Since(s.lastRender) < 500*time.Millisecond {
		return
	}
	s.prepareDistributedStats()
	s.prepareVoIPStats()
	if s.ready && s.dirty {
		s.viewport.SetContent(s.renderContent())
		s.dirty = false
		s.lastRender = time.Now()
	}
}

// View renders the statistics view
func (s *StatisticsView) View() string {
	if !s.ready {
		return ""
	}

	if (s.stats == nil || s.stats.TotalPackets == 0) && s.offlineGlobal == nil && !s.HasProtocolStats() && !s.hasReceiverPacketBatchReports() && !s.hasProtocolDiagnostics() && !s.hasLocalTCPDiagnostics() && !(s.currentSubView == SubViewDistributed && s.HasDistributedData()) {
		emptyStyle := lipgloss.NewStyle().
			Foreground(lipgloss.Color("240")).
			Align(lipgloss.Center, lipgloss.Center).
			Width(s.width).
			Height(s.height)
		empty := emptyStyle.Render("No statistics available yet...")
		return OverlayScrollbar(empty, s.displayWidth-1, 0, RenderScrollbar(0, s.height, 0, s.height, s.theme))
	}

	view := s.viewport.View()
	bar := RenderScrollbar(s.viewport.TotalLineCount(), s.viewport.Height, s.viewport.YOffset, s.viewport.Height, s.theme)
	return OverlayScrollbar(view, s.displayWidth-1, 0, bar)
}

// renderContent generates the statistics content based on current sub-view
func (s *StatisticsView) renderContent() string {
	if s.offlineAnalysisPending {
		return s.renderOfflineStatistics() + "\n\nProtocol statistics, Events, Calls and application metadata pending ordered analysis."
	}
	if s.stats == nil || s.stats.TotalPackets == 0 {
		if s.currentSubView == SubViewDistributed && s.HasDistributedData() {
			return s.renderSubViewHeader() + "\n\n" + s.renderDistributedSubView()
		}
		parts := []string{s.renderOfflineStatistics()}
		if s.hasLocalTCPDiagnostics() {
			parts = append(parts, s.renderLocalTCPDiagnostics())
		}
		if s.hasProtocolDiagnostics() {
			parts = append(parts, s.renderProtocolDiagnostics())
		}
		if s.hasReceiverPacketBatchReports() {
			parts = append(parts, s.renderReceiverPacketBatchReports())
		}
		if s.HasProtocolStats() {
			parts = append(parts, s.renderProtocolStats())
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	}

	var result strings.Builder

	// Render sub-view navigation header
	result.WriteString(s.renderSubViewHeader())
	result.WriteString("\n\n")

	// Render content based on current sub-view
	switch s.currentSubView {
	case SubViewOverview:
		result.WriteString(s.renderOverviewSubView())
	case SubViewDistributed:
		result.WriteString(s.renderDistributedSubView())
	}
	if diagnostics := s.renderOfflineStatistics(); diagnostics != "" {
		result.WriteString("\n")
		result.WriteString(diagnostics)
	}
	if s.currentSubView == SubViewOverview {
		result.WriteString(s.renderLocalTCPDiagnostics())
	}

	return result.String()
}

// renderSubViewHeader renders the sub-view navigation header
func (s *StatisticsView) renderSubViewHeader() string {
	var result strings.Builder

	// Style for selected view
	selectedStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.CursorFg).
		Background(s.theme.SuccessColor).
		Padding(0, 1)

	// Style for unselected views
	normalStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("240")).
		Padding(0, 1)

	// Style for number keys
	keyStyle := lipgloss.NewStyle().
		Foreground(s.theme.SuccessColor).
		Bold(true)

	result.WriteString("View: ")
	currentX := 6 // "View: " is 6 chars

	// Reset and rebuild click regions
	s.subViewRegions = make([]ClickRegion, 0, len(AllSubViews()))

	for i, sv := range AllSubViews() {
		keyNum := fmt.Sprintf("%d", i+1)
		label := keyNum + ":" + sv.ShortString()
		// Width = content + padding (1 left + 1 right)
		itemWidth := len(label) + 2

		// Track click region before rendering
		s.subViewRegions = append(s.subViewRegions, ClickRegion{
			StartX: currentX,
			EndX:   currentX + itemWidth,
		})

		if sv == s.currentSubView {
			result.WriteString(selectedStyle.Render(label))
		} else {
			result.WriteString(normalStyle.Render(keyStyle.Render(keyNum) + ":" + sv.ShortString()))
		}
		result.WriteString(" ")
		currentX += itemWidth + 1 // +1 for the space after
	}

	return result.String()
}

// renderOverviewSubView renders the overview dashboard with responsive layout
func (s *StatisticsView) renderOverviewSubView() string {
	mode := responsive.GetLayoutMode(s.width)
	switch mode {
	case responsive.LayoutWide:
		return s.renderOverviewWide()
	case responsive.LayoutMedium:
		return s.renderOverviewMedium()
	default:
		return s.renderOverviewNarrow()
	}
}

// renderOverviewNarrow renders the overview in single-column layout for narrow terminals
func (s *StatisticsView) renderOverviewNarrow() string {
	var result strings.Builder

	// Title style
	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.InfoColor).
		MarginBottom(1)

	// Label style
	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)

	// Value style
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	// Section: Overview
	result.WriteString(titleStyle.Render("📊 Overview"))
	result.WriteString("\n\n")
	result.WriteString(labelStyle.Render("Total Packets: "))
	result.WriteString(valueStyle.Render(formatNumber64(s.stats.TotalPackets)))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Total Bytes: "))
	result.WriteString(valueStyle.Render(formatBytes(s.stats.TotalBytes)))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Avg Packet Size: "))
	var avgSize int64
	if s.stats.TotalPackets > 0 {
		avgSize = s.stats.TotalBytes / s.stats.TotalPackets
	}
	result.WriteString(valueStyle.Render(fmt.Sprintf("%d bytes", avgSize)))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Min/Max Size: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%d / %d bytes", s.stats.MinPacketSize, s.stats.MaxPacketSize)))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Session Duration: "))
	result.WriteString(valueStyle.Render(formatDuration(time.Since(s.startTime))))
	result.WriteString("\n\n")

	// Section: Traffic Rate (compact)
	result.WriteString(s.renderRateSection(titleStyle, labelStyle, valueStyle))
	result.WriteString("\n")

	// Section: TUI Process Metrics
	result.WriteString(s.renderTUIMetrics(titleStyle, labelStyle, valueStyle))
	result.WriteString("\n")

	// Section: Protocol Distribution
	result.WriteString(titleStyle.Render(s.protocolDistributionTitle()))
	result.WriteString("\n\n")

	result.WriteString(s.renderProtocolDistribution(5, s.width))
	result.WriteString("\n")

	// Section: Top Sources (compact, 5 items)
	result.WriteString(titleStyle.Render("⬆️  Top Source IPs"))
	result.WriteString("\n\n")

	topSources := s.stats.SourceCounts.GetTopN(5)
	for _, sc := range topSources {
		result.WriteString(fmt.Sprintf("  %-45s %6d packets\n", sc.Key, sc.Count))
	}
	result.WriteString("\n")

	// Section: Top Destinations (compact, 5 items)
	result.WriteString(titleStyle.Render("⬇️  Top Destination IPs"))
	result.WriteString("\n\n")

	topDests := s.stats.DestCounts.GetTopN(5)
	for _, dc := range topDests {
		result.WriteString(fmt.Sprintf("  %-45s %6d packets\n", dc.Key, dc.Count))
	}
	result.WriteString("\n")

	// Section: Protocol-Specific Stats (if protocol filter is active)
	if s.HasProtocolStats() {
		result.WriteString(s.renderProtocolStats())
		result.WriteString("\n")
	}

	// Section: System Health (compact)
	result.WriteString(s.renderHealthSection(titleStyle))

	return result.String()
}

// renderOverviewMedium renders the overview in single-column layout for medium terminals (80-119 chars)
func (s *StatisticsView) renderOverviewMedium() string {
	var result strings.Builder

	// Full-width cards
	cardWidth := s.width - 2
	contentWidth := cardWidth - 2

	// 1. Capture
	captureContent := s.buildCaptureContent()
	captureCard := dashboard.NewCard("CAPTURE", captureContent, s.theme,
		dashboard.WithIcon("📊"),
		dashboard.WithWidth(cardWidth))
	result.WriteString(captureCard.Render())
	result.WriteString("\n")

	// 2. System Health
	healthContent := s.buildHealthContent(contentWidth)
	healthCard := dashboard.NewCard("SYSTEM HEALTH", healthContent, s.theme,
		dashboard.WithIcon("🩺"),
		dashboard.WithWidth(cardWidth))
	result.WriteString(healthCard.Render())
	result.WriteString("\n")

	// 3. Traffic Rate
	rateContent := s.buildTrafficRateContentCompact(contentWidth)
	rateCard := dashboard.NewCard("TRAFFIC RATE", rateContent, s.theme,
		dashboard.WithIcon("📈"),
		dashboard.WithWidth(cardWidth))
	result.WriteString(rateCard.Render())
	result.WriteString("\n")

	// 4. TUI Process (with CPU sparkline)
	tuiContent := s.buildTUIContentWide(contentWidth, 0)
	tuiCard := dashboard.NewCard("TUI PROCESS", tuiContent, s.theme,
		dashboard.WithIcon("💻"),
		dashboard.WithWidth(cardWidth))
	result.WriteString(tuiCard.Render())
	result.WriteString("\n")

	// 5. Top Talkers
	talkersContent := s.buildTopTalkersCombinedContent(
		s.stats.SourceCounts.GetTopN(5),
		s.stats.DestCounts.GetTopN(5),
		contentWidth)
	talkersCard := dashboard.NewCard("TOP TALKERS", talkersContent, s.theme,
		dashboard.WithIcon("🔊"),
		dashboard.WithWidth(cardWidth))
	result.WriteString(talkersCard.Render())
	result.WriteString("\n")

	// 6. Protocol Distribution
	protocolContent := s.renderProtocolDistribution(5, contentWidth)
	protocolCard := dashboard.NewCard("PROTOCOL DISTRIBUTION", protocolContent, s.theme,
		dashboard.WithIcon("🔌"),
		dashboard.WithWidth(cardWidth))
	result.WriteString(protocolCard.Render())

	// Section: Protocol-Specific Stats (if protocol filter is active)
	if s.HasProtocolStats() {
		result.WriteString("\n")
		result.WriteString(s.renderProtocolStats())
	}

	return result.String()
}

// calculateAdaptiveTopListLimit determines the optimal number of items to show in the
// top talkers and protocol distribution lists to fit within the viewport height.
// Returns a value between 5 (minimum) and 10 (maximum).
//
// If the dashboard cards don't fit and the overflow is small (1-5 lines), this reduces
// the top list items to make everything fit without scrolling. For larger overflows,
// it returns the default limit and lets the user scroll.
func (s *StatisticsView) calculateAdaptiveTopListLimit() int {
	const (
		defaultLimit   = 10
		minLimit       = 5
		maxAdaptiveGap = 5 // Only adapt if overflow is 1-5 lines
		headerOverhead = 2 // renderContent adds: header line + blank line
	)

	// Render with default limit to measure height
	content := s.renderOverviewWideWithLimit(defaultLimit)
	contentHeight := strings.Count(content, "\n") + 1

	// Calculate total needed height (content + header overhead)
	totalNeeded := contentHeight + headerOverhead

	// Calculate overflow
	overflow := totalNeeded - s.height

	// If fits or overflow too large, use default
	if overflow <= 0 || overflow > maxAdaptiveGap {
		return defaultLimit
	}

	// Calculate reduced limit
	newLimit := defaultLimit - overflow
	if newLimit < minLimit {
		newLimit = minLimit
	}

	return newLimit
}

// renderOverviewWide renders the overview in optimal 2-column layout for wide terminals (>=120 chars)
func (s *StatisticsView) renderOverviewWide() string {
	topListLimit := s.calculateAdaptiveTopListLimit()
	return s.renderOverviewWideWithLimit(topListLimit)
}

// renderOverviewWideWithLimit renders the wide overview with a specified top list item limit.
func (s *StatisticsView) renderOverviewWideWithLimit(topListLimit int) string {
	var result strings.Builder
	gap := 2
	// colWidth is the total column width including card border
	colWidth := (s.width - gap) / 2
	// cardWidth is the lipgloss Width() value (excludes border, includes padding)
	cardWidth := colWidth - 2
	// contentWidth is the actual content area inside the card (excludes border and padding)
	contentWidth := cardWidth - 2

	layout := dashboard.NewColumnLayout(gap)

	// Row 1: Capture (left) + Traffic Rate (right)
	captureContent := s.buildCaptureContentWide(contentWidth)
	rateContent := s.buildTrafficRateContentCompact(contentWidth)

	captureCard := dashboard.NewCard("CAPTURE", captureContent, s.theme,
		dashboard.WithIcon("📊"),
		dashboard.WithWidth(cardWidth))
	rateCard := dashboard.NewCard("TRAFFIC RATE", rateContent, s.theme,
		dashboard.WithIcon("📈"),
		dashboard.WithWidth(cardWidth))

	row1Height := maxInt(captureCard.ContentHeight(), rateCard.ContentHeight())
	captureCard.Height = row1Height
	rateCard.Height = row1Height

	result.WriteString(layout.JoinSideBySide(captureCard.Render(), rateCard.Render(), colWidth, colWidth))
	result.WriteString("\n")

	// Row 2: System Health (left) + TUI Process (right)
	healthContent := s.buildHealthContent(contentWidth)
	// Build TUI card first to determine target height
	tuiContent := s.buildTUIContentWide(contentWidth, 0)

	healthCard := dashboard.NewCard("SYSTEM HEALTH", healthContent, s.theme,
		dashboard.WithIcon("🩺"),
		dashboard.WithWidth(cardWidth))
	tuiCard := dashboard.NewCard("TUI PROCESS", tuiContent, s.theme,
		dashboard.WithIcon("💻"),
		dashboard.WithWidth(cardWidth))

	row2Height := maxInt(healthCard.ContentHeight(), tuiCard.ContentHeight())
	healthCard.Height = row2Height
	tuiCard.Height = row2Height

	result.WriteString(layout.JoinSideBySide(healthCard.Render(), tuiCard.Render(), colWidth, colWidth))
	result.WriteString("\n")

	// Row 3: Top Talkers (left) + Protocol Distribution (right)
	talkersContent := s.buildTopTalkersCombinedContent(
		s.stats.SourceCounts.GetTopN(topListLimit),
		s.stats.DestCounts.GetTopN(topListLimit),
		contentWidth)
	protocolContent := s.renderProtocolDistribution(topListLimit, contentWidth)

	talkersCard := dashboard.NewCard("TOP TALKERS", talkersContent, s.theme,
		dashboard.WithIcon("🔊"),
		dashboard.WithWidth(cardWidth))
	protocolCard := dashboard.NewCard("PROTOCOL DISTRIBUTION", protocolContent, s.theme,
		dashboard.WithIcon("🔌"),
		dashboard.WithWidth(cardWidth))

	row3Height := maxInt(talkersCard.ContentHeight(), protocolCard.ContentHeight())
	talkersCard.Height = row3Height
	protocolCard.Height = row3Height

	result.WriteString(layout.JoinSideBySide(talkersCard.Render(), protocolCard.Render(), colWidth, colWidth))

	// Section: Protocol-Specific Stats (if protocol filter is active)
	if s.HasProtocolStats() {
		result.WriteString("\n")
		result.WriteString(s.renderProtocolStats())
	}

	return result.String()
}

// buildCaptureContent builds the capture stats content for cards
func (s *StatisticsView) buildCaptureContent() string {
	var content strings.Builder

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	content.WriteString(labelStyle.Render("Packets: "))
	content.WriteString(valueStyle.Render(formatNumber64(s.stats.TotalPackets)))
	content.WriteString("\n")
	content.WriteString(labelStyle.Render("Bytes:   "))
	content.WriteString(valueStyle.Render(formatBytes(s.stats.TotalBytes)))
	content.WriteString("\n")
	content.WriteString(labelStyle.Render("Duration:"))
	content.WriteString(valueStyle.Render(formatDuration(time.Since(s.startTime))))

	return content.String()
}

// buildCaptureContentWide builds the capture stats content for wide layout with stat boxes
func (s *StatisticsView) buildCaptureContentWide(availableWidth int) string {
	var content strings.Builder

	// Add empty line between heading and content
	content.WriteString("\n")

	// Calculate stat box width: divide available width among 3 boxes with gaps
	// Each box has 2 chars of border, so we need to account for that
	numBoxes := 3
	gap := 1
	totalGaps := gap * (numBoxes - 1)
	boxWidth := (availableWidth - totalGaps) / numBoxes
	if boxWidth < 10 {
		boxWidth = 10 // minimum
	}

	// Create stat boxes for key metrics with explicit widths
	packetsBox := dashboard.NewStatBox(
		formatNumber64(s.stats.TotalPackets),
		"packets",
		s.theme,
		dashboard.WithStatBoxWidth(boxWidth),
	)
	bytesBox := dashboard.NewStatBox(
		formatBytes(s.stats.TotalBytes),
		"bytes",
		s.theme,
		dashboard.WithStatBoxWidth(boxWidth),
	)
	durationBox := dashboard.NewStatBox(
		formatDuration(time.Since(s.startTime)),
		"duration",
		s.theme,
		dashboard.WithStatBoxWidth(boxWidth),
	)

	// Render boxes in a row
	content.WriteString(dashboard.StatBoxRow([]*dashboard.StatBox{packetsBox, bytesBox, durationBox}, gap))

	// Add avg/min/max below
	var avgSize int64
	if s.stats.TotalPackets > 0 {
		avgSize = s.stats.TotalBytes / s.stats.TotalPackets
	}

	avgStyle := lipgloss.NewStyle().Foreground(s.theme.StatusBarFg)
	content.WriteString("\n")
	content.WriteString(avgStyle.Render(fmt.Sprintf("  %d avg  •  %d-%d bytes",
		avgSize, s.stats.MinPacketSize, s.stats.MaxPacketSize)))

	return content.String()
}

// buildTUIContent builds the TUI process metrics content for cards
func (s *StatisticsView) buildTUIContent() string {
	var content strings.Builder

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	cpuStr := "N/A"
	if s.tuiMetrics != nil && s.tuiMetrics.CPUPercent >= 0 {
		cpuStr = fmt.Sprintf("%.1f%%", s.tuiMetrics.CPUPercent)
	}

	memStr := "N/A"
	if s.tuiMetrics != nil {
		memStr = formatBytes(int64(s.tuiMetrics.MemoryRSSBytes))
	}

	content.WriteString(labelStyle.Render("CPU: "))
	content.WriteString(valueStyle.Render(cpuStr))
	content.WriteString("  ")
	content.WriteString(labelStyle.Render("RAM: "))
	content.WriteString(valueStyle.Render(memStr))

	return content.String()
}

// buildTUIContentWide builds the TUI process metrics content for wide layout with sparkline.
// If targetHeight > 0, the sparkline is positioned at the bottom with padding in between.
func (s *StatisticsView) buildTUIContentWide(availableWidth, targetHeight int) string {
	var content strings.Builder

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	cpuStr := "N/A"
	if s.tuiMetrics != nil && s.tuiMetrics.CPUPercent >= 0 {
		cpuStr = fmt.Sprintf("%.1f%%", s.tuiMetrics.CPUPercent)
	}

	memStr := "N/A"
	if s.tuiMetrics != nil {
		memStr = formatBytes(int64(s.tuiMetrics.MemoryRSSBytes))
	}

	content.WriteString(labelStyle.Render("  CPU: "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%-8s", cpuStr)))
	content.WriteString(labelStyle.Render("  RAM: "))
	content.WriteString(valueStyle.Render(memStr))

	// Add CPU sparkline if we have enough samples
	if s.cpuTracker != nil && s.cpuTracker.SampleCount() > 2 {
		// Use full available width for sparkline
		sparklineWidth := availableWidth
		if sparklineWidth < 20 {
			sparklineWidth = 20
		}
		samples := s.cpuTracker.GetSamples(sparklineWidth)
		if len(samples) > 0 {
			sparkline := RenderCPUSparkline(samples, sparklineWidth, 5, s.theme, s.cpuTracker.GetPeak())
			sparklineHeight := strings.Count(sparkline, "\n") + 1

			// If targetHeight is set, add padding to push sparkline to bottom
			// Total lines = newlines + sparklineHeight (since countLines = newlines + 1,
			// and sparkline has sparklineHeight-1 internal newlines)
			// To get targetHeight lines: newlines = targetHeight - sparklineHeight
			if targetHeight > 0 {
				paddingLines := targetHeight - sparklineHeight
				for i := 0; i < paddingLines; i++ {
					content.WriteString("\n")
				}
			} else {
				content.WriteString("\n\n")
			}
			content.WriteString(sparkline)
		}
	}

	return content.String()
}

// buildTrafficRateContent builds the traffic rate content for cards
func (s *StatisticsView) buildTrafficRateContent(availableWidth int) string {
	var content strings.Builder

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	rateStats := s.GetRateStats()

	content.WriteString(labelStyle.Render("Current: "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%s pkt/s  |  %s",
		formatRate(rateStats.CurrentPacketsPerSec),
		formatBytesPerSec(rateStats.CurrentBytesPerSec))))
	content.WriteString("\n")
	content.WriteString(labelStyle.Render("Average: "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%s pkt/s  |  %s",
		formatRate(rateStats.AvgPacketsPerSec),
		formatBytesPerSec(rateStats.AvgBytesPerSec))))
	content.WriteString("\n")
	content.WriteString(labelStyle.Render("Peak:    "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%s pkt/s  |  %s",
		formatRate(rateStats.PeakPacketsPerSec),
		formatBytesPerSec(rateStats.PeakBytesPerSec))))

	// Add sparkline if we have enough samples
	if s.rateTracker != nil && s.rateTracker.SampleCount() > 2 {
		sparklineWidth := availableWidth - 10
		if sparklineWidth > 60 {
			sparklineWidth = 60
		}
		if sparklineWidth < 20 {
			sparklineWidth = 20
		}

		rates := s.rateTracker.GetSamples(sparklineWidth)
		if len(rates) > 0 {
			content.WriteString("\n\n")
			// Pad with zeros at the beginning for right-alignment (newest data on right)
			if len(rates) < sparklineWidth {
				padded := make([]float64, sparklineWidth)
				copy(padded[sparklineWidth-len(rates):], rates)
				rates = padded
			}
			sparkline := RenderRateSparkline(rates, sparklineWidth, 3, s.theme, rateStats.PeakPacketsPerSec)
			content.WriteString(sparkline)
		}
	}

	return content.String()
}

// buildTrafficRateContentCompact builds compact traffic rate content for wide layout
func (s *StatisticsView) buildTrafficRateContentCompact(availableWidth int) string {
	var content strings.Builder

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)
	sepStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("240"))

	rateStats := s.GetRateStats()

	// Single line format: Cur | Avg | Peak - fixed width columns for stability
	content.WriteString(labelStyle.Render("Cur: "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%s/s %s",
		formatRateFixed(rateStats.CurrentPacketsPerSec),
		formatBitsPerSec(rateStats.CurrentBytesPerSec))))
	content.WriteString(sepStyle.Render(" • "))
	content.WriteString(labelStyle.Render("Avg: "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%s/s %s",
		formatRateFixed(rateStats.AvgPacketsPerSec),
		formatBitsPerSec(rateStats.AvgBytesPerSec))))
	content.WriteString(sepStyle.Render(" • "))
	content.WriteString(labelStyle.Render("Peak: "))
	content.WriteString(valueStyle.Render(fmt.Sprintf("%s/s %s",
		formatRateFixed(rateStats.PeakPacketsPerSec),
		formatBitsPerSec(rateStats.PeakBytesPerSec))))

	// Add sparkline for wide layout
	if s.rateTracker != nil && s.rateTracker.SampleCount() > 2 {
		// Use full available width for sparkline
		sparklineWidth := availableWidth
		if sparklineWidth < 20 {
			sparklineWidth = 20
		}

		rates := s.rateTracker.GetSamples(sparklineWidth)
		if len(rates) > 0 {
			content.WriteString("\n\n")
			// Pad with zeros at the beginning for right-alignment (newest data on right)
			if len(rates) < sparklineWidth {
				padded := make([]float64, sparklineWidth)
				copy(padded[sparklineWidth-len(rates):], rates)
				rates = padded
			}
			sparkline := RenderRateSparkline(rates, sparklineWidth, 5, s.theme, rateStats.PeakPacketsPerSec)
			content.WriteString(sparkline)
		}
	}

	return content.String()
}

// buildTopTalkersContent builds the top talkers content for cards
func (s *StatisticsView) buildTopTalkersContent(items []KeyCount, availableWidth int) string {
	var content strings.Builder

	// Calculate widths
	ipWidth := availableWidth - 12 // Leave room for count
	if ipWidth < 15 {
		ipWidth = 15
	}
	if ipWidth > 40 {
		ipWidth = 40
	}

	for _, item := range items {
		ip := item.Key
		// Truncate IP if needed
		if len(ip) > ipWidth {
			ip = ip[:ipWidth-3] + "..."
		}
		content.WriteString(fmt.Sprintf("%-*s %8d\n", ipWidth, ip, item.Count))
	}

	return strings.TrimSuffix(content.String(), "\n")
}

// buildTopTalkersCombinedContent builds combined sources and destinations content side by side.
func (s *StatisticsView) buildTopTalkersCombinedContent(sources, dests []KeyCount, availableWidth int) string {
	var content strings.Builder

	// Calculate column width (split available width in half with gap)
	gap := 2
	colWidth := (availableWidth - gap) / 2
	ipWidth := colWidth - 9 // Leave room for count (8 digits + 1 space)
	if ipWidth < 12 {
		ipWidth = 12
	}
	if ipWidth > 30 {
		ipWidth = 30
	}

	// Column headers
	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.InfoColor)

	srcHeader := headerStyle.Render("⬆ SOURCES")
	dstHeader := headerStyle.Render("⬇ DESTINATIONS")

	// Write headers - pad source header to align destination header with its column
	content.WriteString(srcHeader)
	// Calculate padding: we need to reach the start of destination column
	// Source column width = ipWidth + 1 (space) + 8 (count) = ipWidth + 9
	srcHeaderVisualWidth := lipgloss.Width(srcHeader)
	paddingNeeded := (ipWidth + 9) - srcHeaderVisualWidth + gap
	if paddingNeeded > 0 {
		content.WriteString(strings.Repeat(" ", paddingNeeded))
	}
	content.WriteString(dstHeader)
	content.WriteString("\n")

	// Build rows
	maxRows := len(sources)
	if len(dests) > maxRows {
		maxRows = len(dests)
	}

	for i := 0; i < maxRows; i++ {
		// Source column
		if i < len(sources) {
			ip := sources[i].Key
			if len(ip) > ipWidth {
				ip = ip[:ipWidth-3] + "..."
			}
			content.WriteString(fmt.Sprintf("%-*s %8d", ipWidth, ip, sources[i].Count))
		} else {
			content.WriteString(strings.Repeat(" ", ipWidth+9))
		}

		content.WriteString(strings.Repeat(" ", gap))

		// Destination column
		if i < len(dests) {
			ip := dests[i].Key
			if len(ip) > ipWidth {
				ip = ip[:ipWidth-3] + "..."
			}
			content.WriteString(fmt.Sprintf("%-*s %8d", ipWidth, ip, dests[i].Count))
		}

		if i < maxRows-1 {
			content.WriteString("\n")
		}
	}

	return content.String()
}

// renderTrafficSubView renders detailed traffic rate information
func (s *StatisticsView) renderTrafficSubView() string {
	var result strings.Builder

	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.InfoColor).
		MarginBottom(1)

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)

	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	result.WriteString(titleStyle.Render("📈 Traffic Rate Details"))
	result.WriteString("\n\n")

	rateStats := s.GetRateStats()

	// Current rates
	result.WriteString(labelStyle.Render("Current Packet Rate: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s packets/sec", formatRate(rateStats.CurrentPacketsPerSec))))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Current Byte Rate:   "))
	result.WriteString(valueStyle.Render(formatBytesPerSec(rateStats.CurrentBytesPerSec)))
	result.WriteString("\n\n")

	// Average rates
	result.WriteString(labelStyle.Render("Average Packet Rate: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s packets/sec", formatRate(rateStats.AvgPacketsPerSec))))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Average Byte Rate:   "))
	result.WriteString(valueStyle.Render(formatBytesPerSec(rateStats.AvgBytesPerSec)))
	result.WriteString("\n\n")

	// Peak rates
	result.WriteString(labelStyle.Render("Peak Packet Rate:    "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s packets/sec", formatRate(rateStats.PeakPacketsPerSec))))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Peak Byte Rate:      "))
	result.WriteString(valueStyle.Render(formatBytesPerSec(rateStats.PeakBytesPerSec)))
	result.WriteString("\n\n")

	// Render sparkline for packet rate trend (larger)
	if s.rateTracker != nil && s.rateTracker.SampleCount() > 2 {
		sparklineWidth := 60
		if s.width > 0 && s.width < 100 {
			sparklineWidth = s.width - 20
		}

		rates := s.rateTracker.GetSamples(sparklineWidth)
		if len(rates) > 0 {
			result.WriteString(labelStyle.Render("Packet Rate Trend:"))
			result.WriteString("\n")
			// Pad with zeros at the beginning for right-alignment (newest data on right)
			if len(rates) < sparklineWidth {
				padded := make([]float64, sparklineWidth)
				copy(padded[sparklineWidth-len(rates):], rates)
				rates = padded
			}
			sparkline := RenderRateSparkline(rates, sparklineWidth, 5, s.theme, rateStats.PeakPacketsPerSec)
			result.WriteString(sparkline)
			result.WriteString("\n")
		}
	}

	// Protocol distribution
	result.WriteString("\n")
	result.WriteString(titleStyle.Render(s.protocolDistributionTitle()))
	result.WriteString("\n\n")

	result.WriteString(s.renderProtocolDistribution(10, s.width))

	return result.String()
}

// renderHealthSubView renders detailed system health information
func (s *StatisticsView) renderHealthSubView() string {
	var result strings.Builder

	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.InfoColor).
		MarginBottom(1)

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)

	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	result.WriteString(titleStyle.Render("🩺 System Health"))
	result.WriteString("\n\n")

	// Health summary
	result.WriteString(s.renderHealthSection(titleStyle))
	result.WriteString("\n")

	// Bridge Performance (detailed)
	if s.bridgeStats != nil && s.bridgeStats.PacketsReceived > 0 {
		result.WriteString(titleStyle.Render("🌉 Bridge Performance"))
		result.WriteString("\n\n")

		// Exact ingress vs detail-feed delivery and loss stages.
		result.WriteString(labelStyle.Render("Packets Received:   "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d", s.bridgeStats.PacketsReceived)))
		result.WriteString("\n")
		result.WriteString(labelStyle.Render("Packets Delivered:  "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d (%.1f%% retained)",
			s.bridgeStats.deliveredPackets(), s.bridgeStats.RetentionRatio()*100)))
		result.WriteString("\n")
		result.WriteString(labelStyle.Render("Sampled Out:        "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d", s.bridgeStats.PacketsSampledOut)))
		result.WriteString("\n")
		result.WriteString(labelStyle.Render("Batch Queue Drops:  "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d", s.bridgeStats.BatchQueuePacketDrops)))
		result.WriteString("\n")
		result.WriteString(labelStyle.Render("Pending Evictions:  "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d", s.bridgeStats.PendingPacketEvictions)))
		result.WriteString("\n")

		// Current sampling policy, distinct from cumulative packet retention above.
		result.WriteString(labelStyle.Render("Current Sampling:   "))
		samplingPct := float64(s.bridgeStats.SamplingRatio) / 10.0
		if samplingPct >= 100.0 {
			result.WriteString(valueStyle.Render("100% (full)"))
		} else {
			result.WriteString(valueStyle.Render(fmt.Sprintf("%.1f%%", samplingPct)))
		}
		result.WriteString("\n")

		// Batches dropped
		result.WriteString(labelStyle.Render("Batches Sent:       "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d", s.bridgeStats.BatchesSent)))
		result.WriteString("\n")
		result.WriteString(labelStyle.Render("Batches Dropped:    "))
		result.WriteString(valueStyle.Render(fmt.Sprintf("%d", s.bridgeStats.BatchesDropped)))
		if s.bridgeStats.BatchesDropped > 0 {
			dropPct := float64(s.bridgeStats.BatchesDropped) / float64(s.bridgeStats.BatchesSent+s.bridgeStats.BatchesDropped) * 100
			if dropPct > 10 {
				warnStyle := lipgloss.NewStyle().Foreground(s.theme.ErrorColor)
				result.WriteString(warnStyle.Render(fmt.Sprintf(" (%.1f%%)", dropPct)))
			} else if dropPct > 1 {
				warnStyle := lipgloss.NewStyle().Foreground(s.theme.WarningColor)
				result.WriteString(warnStyle.Render(fmt.Sprintf(" (%.1f%%)", dropPct)))
			} else {
				result.WriteString(valueStyle.Render(fmt.Sprintf(" (%.1f%%)", dropPct)))
			}
		}
		result.WriteString("\n\n")

		// Queue depth with progress bar
		if s.bridgeStats.MaxQueueDepth > 0 && s.queueBar != nil {
			result.WriteString(s.queueBar.RenderQueue(
				s.bridgeStats.QueueDepth,
				s.bridgeStats.MaxQueueDepth,
				"Queue Depth"))
			result.WriteString("\n\n")
		}

		// Recent drop rate
		result.WriteString(labelStyle.Render("Recent Drop Rate:   "))
		recentDropPct := float64(s.bridgeStats.RecentDropRate) / 10.0
		if recentDropPct < 0.1 {
			result.WriteString(valueStyle.Render("0% (no throttling)"))
		} else if recentDropPct < 1.0 {
			result.WriteString(valueStyle.Render(fmt.Sprintf("%.1f%% (mild throttling)", recentDropPct)))
		} else if recentDropPct < 10.0 {
			warnStyle := lipgloss.NewStyle().Foreground(s.theme.WarningColor)
			result.WriteString(warnStyle.Render(fmt.Sprintf("%.1f%% (moderate throttling)", recentDropPct)))
		} else {
			warnStyle := lipgloss.NewStyle().Foreground(s.theme.ErrorColor)
			result.WriteString(warnStyle.Render(fmt.Sprintf("%.1f%% (heavy throttling)", recentDropPct)))
		}
		result.WriteString("\n")
	} else {
		result.WriteString(valueStyle.Render("  No bridge statistics available\n"))
	}

	return result.String()
}

// renderTopTalkersSubView renders top sources/destinations with selection
func (s *StatisticsView) renderTopTalkersSubView() string {
	var result strings.Builder

	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.InfoColor).
		MarginBottom(1)

	// Tab style for section toggle
	activeTabStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.SelectionFg).
		Background(s.theme.SuccessColor).
		Padding(0, 1)

	inactiveTabStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("240")).
		Padding(0, 1)

	selectedStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.SelectionFg).
		Background(s.theme.SelectionBg)

	normalStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	hintStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("240"))

	result.WriteString(titleStyle.Render("🔝 Top Talkers"))
	result.WriteString("\n\n")

	// Section toggle
	result.WriteString("Section: ")
	if s.talkerSection == TalkerSectionSources {
		result.WriteString(activeTabStyle.Render("⬆️ Sources"))
		result.WriteString(" ")
		result.WriteString(inactiveTabStyle.Render("⬇️ Destinations"))
	} else {
		result.WriteString(inactiveTabStyle.Render("⬆️ Sources"))
		result.WriteString(" ")
		result.WriteString(activeTabStyle.Render("⬇️ Destinations"))
	}
	result.WriteString(hintStyle.Render("  (h/l or ←/→ to switch, Enter to filter)"))
	result.WriteString("\n\n")

	// Get items based on section
	var items []KeyCount
	if s.talkerSection == TalkerSectionSources {
		items = s.stats.SourceCounts.GetTopN(s.maxTalkersShown)
	} else {
		items = s.stats.DestCounts.GetTopN(s.maxTalkersShown)
	}

	// Calculate dynamic column widths based on available space
	// Layout: "  IP COUNT packets\n" or "▶ IP COUNT packets\n"
	// Fixed: 2 (prefix) + 1 (space) + 8 (count) + 8 (" packets") = 19 chars minimum
	const (
		prefixWidth = 2
		countWidth  = 8
		suffixWidth = 8 // " packets"
		spacing     = 1
		minIPWidth  = 15
		maxIPWidth  = 45
	)

	ipWidth := maxIPWidth
	if s.width > 0 {
		available := s.width - prefixWidth - spacing - countWidth - suffixWidth - 2
		if available < minIPWidth {
			ipWidth = minIPWidth
		} else if available < maxIPWidth {
			ipWidth = available
		}
	}

	// Format string for consistent alignment
	lineFormat := fmt.Sprintf("%%-%ds %%%dd packets", ipWidth, countWidth)

	// Render items with selection highlighting
	for i, item := range items {
		prefix := "  "
		// Truncate IP if needed
		ip := item.Key
		if len(ip) > ipWidth {
			ip = ip[:ipWidth-3] + "..."
		}
		line := fmt.Sprintf(lineFormat, ip, item.Count)

		if i == s.selectedIndex {
			result.WriteString(selectedStyle.Render("▶ " + line))
		} else {
			result.WriteString(prefix)
			result.WriteString(normalStyle.Render(line))
		}
		result.WriteString("\n")
	}

	// Navigation hint
	result.WriteString("\n")
	result.WriteString(hintStyle.Render("j/k or ↑/↓ to navigate"))

	return result.String()
}

// renderDistributedSubView renders distributed mode statistics
func (s *StatisticsView) renderDistributedSubView() string {
	var result strings.Builder

	titleStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(s.theme.InfoColor).
		MarginBottom(1)

	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)

	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	dimStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("240"))

	healthyStyle := lipgloss.NewStyle().
		Foreground(s.theme.SuccessColor).
		Bold(true)

	warningStyle := lipgloss.NewStyle().
		Foreground(s.theme.WarningColor).
		Bold(true)

	errorStyle := lipgloss.NewStyle().
		Foreground(s.theme.ErrorColor).
		Bold(true)

	result.WriteString(titleStyle.Render("🌐 Distributed Mode Statistics"))
	result.WriteString("\n\n")

	// Check if we have distributed data
	if s.distributedStats == nil || s.distributedStats.TotalHunters == 0 {
		if s.hasReceiverPacketBatchReports() || s.hasProcessorPacketCounters() || s.hasForwardingCounters() || s.hasProtocolDiagnostics() {
			result.WriteString(s.renderReceiverPacketBatchReports())
			result.WriteString(s.renderProcessorCounters())
			result.WriteString(s.renderForwardingCounters())
			result.WriteString(s.renderProtocolDiagnostics())
			return result.String()
		}
		result.WriteString(valueStyle.Render("  No distributed nodes connected.\n"))
		result.WriteString(valueStyle.Render("  Connect to a processor node to see:\n"))
		result.WriteString(dimStyle.Render("    • Fleet overview (hunters/processors)\n"))
		result.WriteString(dimStyle.Render("    • Combined throughput\n"))
		result.WriteString(dimStyle.Render("    • Per-hunter contribution\n"))
		result.WriteString(dimStyle.Render("    • Load distribution\n"))
		return result.String()
	}

	ds := s.distributedStats

	// Fleet Overview Section
	result.WriteString(titleStyle.Render("📊 Fleet Overview"))
	result.WriteString("\n\n")

	// Processors status
	result.WriteString(labelStyle.Render("Processors: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%d total", ds.TotalProcessors)))
	if ds.HealthyProcessors > 0 {
		result.WriteString("  ")
		result.WriteString(healthyStyle.Render(fmt.Sprintf("✓ %d healthy", ds.HealthyProcessors)))
	}
	if ds.TotalProcessors-ds.HealthyProcessors > 0 {
		result.WriteString("  ")
		result.WriteString(warningStyle.Render(fmt.Sprintf("⚠ %d issues", ds.TotalProcessors-ds.HealthyProcessors)))
	}
	result.WriteString("\n")

	// Hunters status
	result.WriteString(labelStyle.Render("Hunters:    "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%d total", ds.TotalHunters)))
	if ds.HealthyHunters > 0 {
		result.WriteString("  ")
		result.WriteString(healthyStyle.Render(fmt.Sprintf("✓ %d healthy", ds.HealthyHunters)))
	}
	if ds.WarningHunters > 0 {
		result.WriteString("  ")
		result.WriteString(warningStyle.Render(fmt.Sprintf("⚠ %d warning", ds.WarningHunters)))
	}
	if ds.ErrorHunters > 0 {
		result.WriteString("  ")
		result.WriteString(errorStyle.Render(fmt.Sprintf("✗ %d error", ds.ErrorHunters)))
	}
	result.WriteString("\n\n")

	// Fleet Health Summary
	result.WriteString(s.renderFleetHealthSummary())
	result.WriteString("\n")

	// Combined Throughput Section
	result.WriteString(titleStyle.Render("📈 Combined Throughput"))
	result.WriteString("\n\n")

	result.WriteString(labelStyle.Render("Packets Captured:  "))
	result.WriteString(valueStyle.Render(ds.PacketSources.format(ds.TotalPacketsCaptured, ds.PacketSources.CapturedOverflow)))
	result.WriteString("\n")

	result.WriteString(labelStyle.Render("Packets Forwarded: "))
	result.WriteString(valueStyle.Render(ds.PacketSources.format(ds.TotalPacketsForwarded, ds.PacketSources.ForwardedOverflow)))
	result.WriteString("\n")

	result.WriteString(labelStyle.Render("Reported drops:    "))
	result.WriteString(valueStyle.Render(ds.PacketSources.format(ds.TotalPacketsDropped, ds.PacketSources.DroppedOverflow)))
	if ds.OverallDropRateAvailable {
		dropColor := s.theme.SuccessColor
		if ds.OverallDropRate > 1 {
			dropColor = s.theme.WarningColor
		}
		if ds.OverallDropRate > 5 {
			dropColor = s.theme.ErrorColor
		}
		dropStyle := lipgloss.NewStyle().Foreground(dropColor)
		result.WriteString(dropStyle.Render(fmt.Sprintf(" (%.2f%% reported drops/captured record; %d/%d sources)", ds.OverallDropRate, ds.DropRateSources, ds.PacketSources.Total)))
	} else {
		result.WriteString(" (ratio unavailable)")
	}
	result.WriteString("\nReported drops/captured record is a pressure heuristic, not unique packet loss.")
	result.WriteString("\n\n")

	// Resource Usage
	result.WriteString(titleStyle.Render("💻 Fleet Resources"))
	result.WriteString("\n\n")

	result.WriteString(labelStyle.Render("Avg CPU Usage:     "))
	if ds.FleetCPUSources > 0 {
		cpuColor := s.theme.SuccessColor
		if ds.FleetCPUPercent > 25 {
			cpuColor = s.theme.CautionColor
		}
		if ds.FleetCPUPercent > 50 {
			cpuColor = s.theme.WarningColor
		}
		if ds.FleetCPUPercent > 75 {
			cpuColor = s.theme.ErrorColor
		}
		cpuStyle := lipgloss.NewStyle().Foreground(cpuColor)
		result.WriteString(cpuStyle.Render(fmt.Sprintf("%.1f%%", ds.FleetCPUPercent)))
		if ds.FleetCPUSources < ds.TotalHunters {
			result.WriteString(fmt.Sprintf(" (%d/%d sources reported CPU)", ds.FleetCPUSources, ds.TotalHunters))
		}
	} else {
		result.WriteString(dimStyle.Render("N/A"))
	}
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("  Capture buffer: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("regular %s, SIP %s",
		ds.PacketSources.format(ds.regularInputDrops.count, ds.regularInputDrops.overflow),
		ds.PacketSources.format(ds.sipInputDrops.count, ds.sipInputDrops.overflow))))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("  Legacy processing/delivery: "))
	result.WriteString(valueStyle.Render(ds.PacketSources.format(ds.legacyPostCaptureDrops.count, ds.legacyPostCaptureDrops.overflow)))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("  Retirement discards: "))
	result.WriteString(valueStyle.Render(s.retirementDiscardSummary()))
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("  SIP priority pressure: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s demotions (not loss)", ds.PacketSources.format(ds.TotalSIPDemotions, ds.sipDemotionsOverflow))))
	result.WriteString("\n")

	result.WriteString(labelStyle.Render("Total Memory RSS:  "))
	if ds.FleetMemorySources == 0 {
		result.WriteString(dimStyle.Render("unavailable"))
	} else {
		result.WriteString(valueStyle.Render(diagnosticMemoryBytes(ds.FleetMemoryRSS, ds.MemoryTotalsAvailable)))
		if ds.MemoryTotalsAvailable && ds.FleetMemorySources < ds.TotalHunters {
			result.WriteString(fmt.Sprintf(" (%d/%d sources reported RSS)", ds.FleetMemorySources, ds.TotalHunters))
		}
	}
	result.WriteString("\n")
	result.WriteString(labelStyle.Render("Finite memory pressure: "))
	if ds.FleetMemoryPressureAvailable {
		memColor := s.theme.SuccessColor
		if ds.FleetMemoryPercent > 70 {
			memColor = s.theme.WarningColor
		}
		if ds.FleetMemoryPercent > 90 {
			memColor = s.theme.ErrorColor
		}
		memStyle := lipgloss.NewStyle().Foreground(memColor)
		result.WriteString(memStyle.Render(fmt.Sprintf("%.1f%% of %s", ds.FleetMemoryPercent, diagnosticMemoryBytes(ds.FleetMemoryLimit, true))))
		result.WriteString(fmt.Sprintf(" (%d/%d sources with usable limits)", ds.FleetFiniteMemorySources, ds.TotalHunters))
	} else {
		result.WriteString(dimStyle.Render("unavailable"))
	}
	result.WriteString("\n\n")

	result.WriteString(s.renderHunterHealth())
	result.WriteString("\n")
	result.WriteString(s.renderHunterRawCustody())
	result.WriteString("\n")
	result.WriteString(s.renderHunterEventLossStatus())
	result.WriteString("\n")
	result.WriteString(s.renderHunterStageLosses())
	result.WriteString("\n")
	result.WriteString(s.renderHunterDetectorDiagnostics())
	result.WriteString(s.renderHunterFragmentDiagnostics())
	result.WriteString(s.renderHunterPacketQueues())
	result.WriteString(s.renderHunterTCPDiagnostics())
	result.WriteString(s.renderReceiverPacketBatchReports())
	result.WriteString(s.renderProcessorCounters())
	result.WriteString(s.renderForwardingCounters())
	result.WriteString(s.renderProtocolDiagnostics())
	result.WriteString("\n")

	// Load Distribution Section (horizontal bar chart)
	result.WriteString(titleStyle.Render("📊 Load Distribution"))
	result.WriteString("\n\n")
	result.WriteString(s.renderLoadDistribution())

	// Last update
	result.WriteString("\n")
	result.WriteString(dimStyle.Render(fmt.Sprintf("Last update: %s", ds.LastUpdate.Format("15:04:05"))))
	result.WriteString("\n")

	return result.String()
}

// renderFleetHealthSummary renders a health summary with color-coded indicators
func (s *StatisticsView) renderFleetHealthSummary() string {
	if s.distributedStats == nil {
		return ""
	}

	ds := s.distributedStats

	// Calculate overall fleet health
	var items []struct {
		Label string
		Level HealthLevel
	}

	// Drop rate health
	dropLevel := diagnosticDropHealth(ds.OverallDropRate, ds.OverallDropRateAvailable)
	items = append(items, struct {
		Label string
		Level HealthLevel
	}{"Drop pressure", dropLevel})

	// CPU health
	if ds.FleetCPUSources > 0 {
		cpuLevel := HealthFromRatio(ds.FleetCPUPercent/100, 0.7, 0.9, true)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"CPU", cpuLevel})
	}

	// Memory health
	if ds.FleetMemoryPressureAvailable {
		memLevel := HealthFromRatio(ds.FleetMemoryPercent/100, 0.7, 0.9, true)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Finite memory", memLevel})
	}

	// Hunter health ratio
	if ds.TotalHunters > 0 {
		healthyRatio := float64(ds.HealthyHunters) / float64(ds.TotalHunters)
		hunterLevel := HealthFromRatio(healthyRatio, 0.9, 0.5, false) // Inverted: high healthy = good
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Hunters", hunterLevel})
	}

	if len(items) > 0 {
		return RenderHealthSummary(s.theme, items)
	}
	return ""
}

// renderLoadDistribution renders a horizontal bar chart showing per-hunter contribution
func (s *StatisticsView) renderLoadDistribution() string {
	if s.distributedStats == nil || len(s.distributedStats.HunterContributions) == 0 {
		return "  No hunter data available\n"
	}
	if !s.distributedStats.PacketSources.exactCaptured() {
		return "  Unavailable (requires an exact captured-packet total)\n"
	}

	var result strings.Builder
	ds := s.distributedStats

	// Show the first five qualified source snapshots in capture-count order.
	top := make([]*HunterContribution, 0, 5)
	for i := range ds.HunterContributions {
		contribution := &ds.HunterContributions[i]
		if contribution.contributesToFleet {
			top = append(top, contribution)
			if len(top) == cap(top) {
				break
			}
		}
	}
	if len(top) == 0 {
		return "  No hunter data available\n"
	}
	maxContrib := top[0].Contribution
	if maxContrib < 1 {
		maxContrib = 100 // Avoid division by zero.
	}

	// Calculate dynamic widths based on available space
	// Layout: "  ● LABEL BAR PERCENT\n"
	// Fixed: 2 (indent) + 2 (status icon + space) + 1 (space) + 1 (space) + 7 (percent " 100.0%") = 13 chars
	const (
		fixedWidth    = 13
		minBarWidth   = 15
		maxBarWidth   = 40
		minLabelWidth = 12
		maxLabelWidth = 25
	)

	barWidth := 30   // default bar width
	labelWidth := 20 // default label width

	if s.width > 0 {
		available := s.width - fixedWidth
		if available > minBarWidth+minLabelWidth {
			// Distribute: 40% to label, 60% to bar
			labelWidth = available * 4 / 10
			barWidth = available - labelWidth

			// Apply constraints
			if labelWidth < minLabelWidth {
				labelWidth = minLabelWidth
			}
			if labelWidth > maxLabelWidth {
				labelWidth = maxLabelWidth
				barWidth = available - labelWidth
			}
			if barWidth < minBarWidth {
				barWidth = minBarWidth
			}
			if barWidth > maxBarWidth {
				barWidth = maxBarWidth
			}
		}
	}

	for _, contrib := range top {

		// Truncate or pad hostname/ID
		label := contrib.Hostname
		if label == "" {
			label = contrib.ID
		}
		if len(label) > labelWidth-1 {
			label = label[:labelWidth-4] + "..."
		}

		// Status indicator
		statusIcon := "●"
		var statusStyle lipgloss.Style
		switch contrib.Status {
		case "healthy":
			statusStyle = lipgloss.NewStyle().Foreground(s.theme.SuccessColor)
		case "warning":
			statusStyle = lipgloss.NewStyle().Foreground(s.theme.WarningColor)
		case "error":
			statusStyle = lipgloss.NewStyle().Foreground(s.theme.ErrorColor)
		default:
			statusStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
		}

		// Calculate bar length
		barLen := int(contrib.Contribution / maxContrib * float64(barWidth))
		if barLen < 1 && contrib.Contribution > 0 {
			barLen = 1
		}

		// Build the bar
		bar := strings.Repeat("█", barLen)
		empty := strings.Repeat("░", barWidth-barLen)

		barStyle := lipgloss.NewStyle().Foreground(s.theme.InfoColor)
		emptyStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
		labelStyle := lipgloss.NewStyle().Foreground(s.theme.StatusBarFg)
		pctStyle := lipgloss.NewStyle().Foreground(s.theme.StatusBarFg).Bold(true)

		result.WriteString("  ")
		result.WriteString(statusStyle.Render(statusIcon))
		result.WriteString(" ")
		result.WriteString(labelStyle.Render(fmt.Sprintf("%-*s", labelWidth, label)))
		result.WriteString(" ")
		result.WriteString(barStyle.Render(bar))
		result.WriteString(emptyStyle.Render(empty))
		result.WriteString(" ")
		result.WriteString(pctStyle.Render(fmt.Sprintf("%5.1f%%", contrib.Contribution)))
		result.WriteString("\n")
	}

	if ds.PacketSources.Reported > len(top) {
		dimStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
		result.WriteString(dimStyle.Render(fmt.Sprintf("  ... and %d more hunters\n", ds.PacketSources.Reported-len(top))))
	}

	return result.String()
}

// getProtocolColor returns the theme color for a protocol
func (s *StatisticsView) getProtocolColor(protocol string) lipgloss.Color {
	switch protocol {
	case "TCP":
		return s.theme.TCPColor
	case "UDP":
		return s.theme.UDPColor
	case "SIP":
		return s.theme.SIPColor
	case "RTP":
		return s.theme.RTPColor
	case "DNS":
		return s.theme.DNSColor
	case "HTTP", "HTTPS", "HTTP2", "gRPC":
		return s.theme.HTTPColor
	case "TLS", "SSL":
		return s.theme.TLSColor
	case "SSH":
		return s.theme.SSHColor
	case "ICMP":
		return s.theme.ICMPColor
	case "ICMPv6":
		return s.theme.ICMPv6Color
	case "ARP":
		return s.theme.ARPColor
	case "OpenVPN", "WireGuard", "IKEv2", "IKEv1", "L2TP", "PPTP":
		return s.theme.VPNColor
	case "NTP":
		return s.theme.InfoColor
	default:
		return s.theme.Foreground
	}
}

// renderProtocolDistribution renders a horizontal bar chart showing protocol distribution
// renderProtocolDistribution renders protocol distribution with dynamic bar widths.
// availableWidth is the total width available for rendering (0 uses default).
func (s *StatisticsView) renderProtocolDistribution(maxProtocols, availableWidth int) string {
	topProtocols := s.stats.ProtocolCounts.GetTopN(maxProtocols)
	if len(topProtocols) == 0 {
		return "  No protocol data available\n"
	}

	var result strings.Builder

	// Find max count for scaling
	maxCount := int64(0)
	for _, pc := range topProtocols {
		if pc.Count > maxCount {
			maxCount = pc.Count
		}
	}
	if maxCount < 1 {
		maxCount = 1 // Avoid division by zero
	}

	// Calculate dynamic widths based on available space
	// Layout: "  LABEL BAR PERCENT\n"
	// Fixed: 2 (indent) + 1 (space) + 1 (space) + 7 (percent " 100.0%") = 11 chars
	const (
		indent        = 2
		spacing       = 2  // spaces between elements
		percentWidth  = 7  // " 100.0%"
		minBarWidth   = 10 // minimum bar width
		maxBarWidth   = 50 // maximum bar width
		minLabelWidth = 8  // minimum label width (for "UNKNOWN")
	)

	labelWidth := 10 // default label width
	barWidth := 30   // default bar width

	if availableWidth > 0 {
		// Calculate bar width from available space
		fixedWidth := indent + spacing + percentWidth + minLabelWidth
		remaining := availableWidth - fixedWidth

		if remaining > minBarWidth {
			// Distribute remaining space: 30% to label expansion, 70% to bar
			extraForLabel := remaining * 3 / 10
			extraForBar := remaining - extraForLabel

			labelWidth = minLabelWidth + extraForLabel
			if labelWidth > 15 {
				labelWidth = 15 // cap label width
			}

			barWidth = extraForBar
			if barWidth < minBarWidth {
				barWidth = minBarWidth
			}
			if barWidth > maxBarWidth {
				barWidth = maxBarWidth
			}
		}
	}

	emptyStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	pctStyle := lipgloss.NewStyle().Foreground(s.theme.StatusBarFg).Bold(true)

	// Add empty line between heading and chart content
	result.WriteString("\n")

	for i, pc := range topProtocols {
		// Get protocol-specific color
		protocolColor := s.getProtocolColor(pc.Key)
		barStyle := lipgloss.NewStyle().Foreground(protocolColor)
		labelStyle := lipgloss.NewStyle().Foreground(protocolColor)

		// Calculate bar length
		barLen := int(float64(pc.Count) / float64(maxCount) * float64(barWidth))
		if barLen < 1 && pc.Count > 0 {
			barLen = 1
		}

		// Build the bar
		bar := strings.Repeat("█", barLen)
		empty := strings.Repeat("░", barWidth-barLen)

		// Calculate percentage
		percentage := float64(pc.Count) / float64(s.stats.TotalPackets) * 100

		result.WriteString("  ")
		result.WriteString(labelStyle.Render(fmt.Sprintf("%-*s", labelWidth, pc.Key)))
		result.WriteString(" ")
		result.WriteString(barStyle.Render(bar))
		result.WriteString(emptyStyle.Render(empty))
		result.WriteString(" ")
		result.WriteString(pctStyle.Render(fmt.Sprintf("%5.1f%%", percentage)))
		// Add newline after each bar except the last one
		if i < len(topProtocols)-1 {
			result.WriteString("\n")
		}
	}

	return result.String()
}

// maxInt returns the maximum of two integers.
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// formatBytes formats bytes into human-readable format
func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

// formatNumber64 formats an int64 number with thousand separators
func formatNumber64(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d", n)
	}

	// Build string from right to left with commas
	s := fmt.Sprintf("%d", n)
	result := make([]byte, 0, len(s)+len(s)/3)

	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			result = append(result, ',')
		}
		result = append(result, byte(c))
	}
	return string(result)
}

// formatDuration formats a duration in a human-readable way
func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		m := int(d.Minutes())
		s := int(d.Seconds()) % 60
		return fmt.Sprintf("%dm %ds", m, s)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	return fmt.Sprintf("%dh %dm", h, m)
}

// formatRate formats a rate value with appropriate units
func formatRate(rate float64) string {
	if rate < 1 {
		return fmt.Sprintf("%.2f", rate)
	}
	if rate < 1000 {
		return fmt.Sprintf("%.0f", rate)
	}
	if rate < 1000000 {
		return fmt.Sprintf("%.1fK", rate/1000)
	}
	return fmt.Sprintf("%.1fM", rate/1000000)
}

// formatRateFixed formats packet rate with fixed width (6 chars) for stable display
func formatRateFixed(rate float64) string {
	if rate < 1 {
		return fmt.Sprintf("%6.2f", rate)
	}
	if rate < 1000 {
		return fmt.Sprintf("%6.0f", rate)
	}
	if rate < 1000000 {
		return fmt.Sprintf("%5.1fK", rate/1000)
	}
	return fmt.Sprintf("%5.1fM", rate/1000000)
}

// formatBytesPerSec formats bytes/second with appropriate units
func formatBytesPerSec(bytesPerSec float64) string {
	if bytesPerSec < 1024 {
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	}
	if bytesPerSec < 1024*1024 {
		return fmt.Sprintf("%.1f KB/s", bytesPerSec/1024)
	}
	if bytesPerSec < 1024*1024*1024 {
		return fmt.Sprintf("%.1f MB/s", bytesPerSec/(1024*1024))
	}
	return fmt.Sprintf("%.1f GB/s", bytesPerSec/(1024*1024*1024))
}

// formatBitsPerSec formats bytes/second as bits/second with appropriate units and fixed width
func formatBitsPerSec(bytesPerSec float64) string {
	bitsPerSec := bytesPerSec * 8
	if bitsPerSec < 1000 {
		return fmt.Sprintf("%5.0f bit/s", bitsPerSec)
	}
	if bitsPerSec < 1000*1000 {
		return fmt.Sprintf("%5.1f Kbit/s", bitsPerSec/1000)
	}
	if bitsPerSec < 1000*1000*1000 {
		return fmt.Sprintf("%5.1f Mbit/s", bitsPerSec/(1000*1000))
	}
	return fmt.Sprintf("%5.1f Gbit/s", bitsPerSec/(1000*1000*1000))
}

// renderRateSection renders the traffic rate section with sparklines
func (s *StatisticsView) renderRateSection(titleStyle, labelStyle, valueStyle lipgloss.Style) string {
	var result strings.Builder

	rateStats := s.GetRateStats()

	result.WriteString(titleStyle.Render("📈 Traffic Rate"))
	result.WriteString("\n\n")

	// Current rates
	result.WriteString(labelStyle.Render("Current: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s pkt/s  |  %s",
		formatRate(rateStats.CurrentPacketsPerSec),
		formatBytesPerSec(rateStats.CurrentBytesPerSec))))
	result.WriteString("\n")

	// Average rates
	result.WriteString(labelStyle.Render("Average: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s pkt/s  |  %s",
		formatRate(rateStats.AvgPacketsPerSec),
		formatBytesPerSec(rateStats.AvgBytesPerSec))))
	result.WriteString("\n")

	// Peak rates
	result.WriteString(labelStyle.Render("Peak:    "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%s pkt/s  |  %s",
		formatRate(rateStats.PeakPacketsPerSec),
		formatBytesPerSec(rateStats.PeakBytesPerSec))))
	result.WriteString("\n\n")

	// Render sparkline for packet rate trend
	if s.rateTracker != nil && s.rateTracker.SampleCount() > 2 {
		// Get rate data for the current time window
		sparklineWidth := 50
		if s.width > 0 && s.width < 80 {
			sparklineWidth = s.width - 20
		}

		rates := s.rateTracker.GetSamples(sparklineWidth)
		if len(rates) > 0 {
			result.WriteString(labelStyle.Render("Packet Rate Trend:"))
			result.WriteString("\n")
			// Pad with zeros at the beginning for right-alignment (newest data on right)
			if len(rates) < sparklineWidth {
				padded := make([]float64, sparklineWidth)
				copy(padded[sparklineWidth-len(rates):], rates)
				rates = padded
			}
			sparkline := RenderRateSparkline(rates, sparklineWidth, 3, s.theme, rateStats.PeakPacketsPerSec)
			result.WriteString(sparkline)
			result.WriteString("\n")
		}
	}

	return result.String()
}

// renderHealthSection renders the system health summary section
func (s *StatisticsView) renderHealthSection(titleStyle lipgloss.Style) string {
	var result strings.Builder

	result.WriteString(titleStyle.Render("🩺 System Health"))
	result.WriteString("\n\n")

	if s.healthIndicator == nil {
		return result.String()
	}

	// Calculate health levels based on available metrics
	var items []struct {
		Label string
		Level HealthLevel
	}

	// Bridge running status - CRITICAL if not running (unless capture completed successfully)
	// For offline capture, the bridge stops after reading all packets, which is normal
	if s.bridgeStats != nil && s.bridgeStats.Running == 0 && s.bridgeStats.PacketsReceived > 0 && s.bridgeStats.CaptureComplete == 0 {
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Bridge", HealthCritical})
	}

	// Drop rate health (inverted: high drop rate = bad)
	dropSummary := s.GetDropSummary()
	if s.stats != nil {
		dropLevel := diagnosticDropHealth(dropSummary.TotalDropRate, dropSummary.TotalDropRateAvailable)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Drop pressure", dropLevel})
	}

	// Queue depth health (if available and capture is running)
	// Skip for completed offline captures since queue depth is not relevant
	if s.bridgeStats != nil && s.bridgeStats.MaxQueueDepth > 0 && s.bridgeStats.CaptureComplete == 0 {
		queueRatio := float64(s.bridgeStats.QueueDepth) / float64(s.bridgeStats.MaxQueueDepth)
		queueLevel := HealthFromRatio(queueRatio, 0.5, 0.85, true)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Queue", queueLevel})
	}

	// Sampling health (inverted: low sampling = bad)
	if s.bridgeStats != nil && s.bridgeStats.SamplingRatio > 0 {
		samplingRatio := float64(s.bridgeStats.SamplingRatio) / 1000.0 // Convert from 1000-scale
		samplingLevel := HealthFromRatio(samplingRatio, 0.5, 0.2, false)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Sampling", samplingLevel})
	}

	// Throttling health
	if s.bridgeStats != nil {
		recentDropPct := float64(s.bridgeStats.RecentDropRate) / 1000.0 // Convert from 1000-scale
		throttleLevel := HealthFromRatio(recentDropPct, 0.01, 0.10, true)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Throttle", throttleLevel})
		if s.bridgeStats.ReassemblyDiscontinuities > 0 || s.bridgeStats.PostReassemblyDroppedChunks > 0 ||
			s.bridgeStats.ParserFramingDiscontinuities > 0 || s.bridgeStats.RecoveryFailures > 0 {
			items = append(items, struct {
				Label string
				Level HealthLevel
			}{"SIP integrity", HealthCritical})
		}
	}

	// Render health indicators
	if len(items) > 0 {
		result.WriteString(RenderHealthSummary(s.theme, items))
		result.WriteString("\n")
	} else {
		result.WriteString("  No health data available\n")
	}

	return result.String()
}

// buildHealthContent builds the health content for card display (without title).
// contentWidth is used for laying out the two-column display with bridge performance.
func (s *StatisticsView) buildHealthContent(contentWidth int) string {
	if s.healthIndicator == nil {
		return "No health data available"
	}

	// Calculate health levels based on available metrics
	var items []struct {
		Label string
		Level HealthLevel
	}

	// Bridge running status - CRITICAL if not running (unless capture completed successfully)
	// For offline capture, the bridge stops after reading all packets, which is normal
	if s.bridgeStats != nil && s.bridgeStats.Running == 0 && s.bridgeStats.PacketsReceived > 0 && s.bridgeStats.CaptureComplete == 0 {
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Bridge", HealthCritical})
	}

	// Drop rate health (inverted: high drop rate = bad)
	dropSummary := s.GetDropSummary()
	if s.stats != nil {
		dropLevel := diagnosticDropHealth(dropSummary.TotalDropRate, dropSummary.TotalDropRateAvailable)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Drop pressure", dropLevel})
	}

	// Queue depth health (if available and capture is running)
	// Skip for completed offline captures since queue depth is not relevant
	if s.bridgeStats != nil && s.bridgeStats.MaxQueueDepth > 0 && s.bridgeStats.CaptureComplete == 0 {
		queueRatio := float64(s.bridgeStats.QueueDepth) / float64(s.bridgeStats.MaxQueueDepth)
		queueLevel := HealthFromRatio(queueRatio, 0.5, 0.85, true)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Queue", queueLevel})
	}

	// Sampling health (inverted: low sampling = bad)
	if s.bridgeStats != nil && s.bridgeStats.SamplingRatio > 0 {
		samplingRatio := float64(s.bridgeStats.SamplingRatio) / 1000.0 // Convert from 1000-scale
		samplingLevel := HealthFromRatio(samplingRatio, 0.5, 0.2, false)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Sampling", samplingLevel})
	}

	// Throttling health
	if s.bridgeStats != nil {
		recentDropPct := float64(s.bridgeStats.RecentDropRate) / 1000.0 // Convert from 1000-scale
		throttleLevel := HealthFromRatio(recentDropPct, 0.01, 0.10, true)
		items = append(items, struct {
			Label string
			Level HealthLevel
		}{"Throttle", throttleLevel})
		if s.bridgeStats.ReassemblyDiscontinuities > 0 || s.bridgeStats.PostReassemblyDroppedChunks > 0 ||
			s.bridgeStats.ParserFramingDiscontinuities > 0 || s.bridgeStats.RecoveryFailures > 0 {
			items = append(items, struct {
				Label string
				Level HealthLevel
			}{"SIP integrity", HealthCritical})
		}
	}

	// No health data
	if len(items) == 0 {
		return "No health data available"
	}

	// Build left column: vertical health indicators
	hi := s.healthIndicator
	var leftLines []string
	titleStyle := lipgloss.NewStyle().Foreground(s.theme.InfoColor).Bold(true)

	// Left column header
	leftLines = append(leftLines, titleStyle.Render("🏠 Local"))
	for _, item := range items {
		leftLines = append(leftLines, hi.RenderWithLabel(item.Label, item.Level))
	}
	leftColumn := strings.Join(leftLines, "\n")

	// Build right column: bridge performance stats or fleet health stats
	var rightLines []string
	labelStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg).
		Bold(true)
	valueStyle := lipgloss.NewStyle().
		Foreground(s.theme.StatusBarFg)

	if s.bridgeStats != nil && s.bridgeStats.PacketsReceived > 0 {
		// Local/Offline capture: show bridge performance stats

		// Bridge header
		rightLines = append(rightLines, titleStyle.Render("🌉 Bridge"))
		if dropSummary.BufferRegularDrops > 0 {
			rightLines = append(rightLines, labelStyle.Render("Capture regular: ")+
				valueStyle.Render(fmt.Sprintf("%d packets", dropSummary.BufferRegularDrops)))
		}
		if dropSummary.BufferSIPDrops > 0 {
			rightLines = append(rightLines, labelStyle.Render("Capture SIP:     ")+
				valueStyle.Render(fmt.Sprintf("%d packets", dropSummary.BufferSIPDrops)))
		}
		if dropSummary.SIPDemotions > 0 {
			rightLines = append(rightLines, labelStyle.Render("SIP priority pressure: ")+
				valueStyle.Render(fmt.Sprintf("%d demotions (not loss)", dropSummary.SIPDemotions)))
		}
		if dropSummary.BufferRegularCapacity > 0 || dropSummary.BufferSIPCapacity > 0 || dropSummary.BufferOutputCapacity > 0 {
			rightLines = append(rightLines, labelStyle.Render("Capture queues: ")+
				valueStyle.Render(fmt.Sprintf("regular %d/%d, SIP %d/%d, output %d/%d",
					dropSummary.BufferRegularLength, dropSummary.BufferRegularCapacity,
					dropSummary.BufferSIPLength, dropSummary.BufferSIPCapacity,
					dropSummary.BufferOutputLength, dropSummary.BufferOutputCapacity)))
		}
		for _, line := range fragmentDiagnosticLines(dropSummary.IPv4Defrag, dropSummary.IPv6Defrag) {
			rightLines = append(rightLines, valueStyle.Render(line))
		}

		// Detail feed retention is packet-based and includes every local shedding stage.
		displayedLine := labelStyle.Render("Retained:  ") +
			valueStyle.Render(fmt.Sprintf("%d (%.0f%%)", s.bridgeStats.deliveredPackets(), s.bridgeStats.RetentionRatio()*100))
		rightLines = append(rightLines, displayedLine)
		displayLoss := s.bridgeStats.PacketsSampledOut + s.bridgeStats.BatchQueuePacketDrops + s.bridgeStats.PendingPacketEvictions
		if displayLoss > 0 {
			rightLines = append(rightLines, labelStyle.Render("Detail loss: ")+
				valueStyle.Render(fmt.Sprintf("%d packets", displayLoss)))
		}
		if s.bridgeStats.ReassemblyDiscontinuities > 0 {
			rightLines = append(rightLines, labelStyle.Render("TCP gaps:   ")+
				valueStyle.Render(fmt.Sprintf("%d (%d bytes)", s.bridgeStats.ReassemblyDiscontinuities, s.bridgeStats.ReassemblyMissingBytes)))
		}
		if s.bridgeStats.PostReassemblyDroppedChunks > 0 {
			rightLines = append(rightLines, labelStyle.Render("SIP queue:  ")+
				valueStyle.Render(fmt.Sprintf("%d chunks (%d bytes)", s.bridgeStats.PostReassemblyDroppedChunks, s.bridgeStats.PostReassemblyDroppedBytes)))
		}
		if s.bridgeStats.ParserFramingDiscontinuities > 0 || s.bridgeStats.RecoveryFailures > 0 {
			rightLines = append(rightLines, labelStyle.Render("SIP parser: ")+
				valueStyle.Render(fmt.Sprintf("%d gaps, %d failed recoveries", s.bridgeStats.ParserFramingDiscontinuities, s.bridgeStats.RecoveryFailures)))
		}

		// Current sampling policy, distinct from cumulative packet retention above.
		samplingPct := float64(s.bridgeStats.SamplingRatio) / 10.0
		samplingText := fmt.Sprintf("%.0f%%", samplingPct)
		if samplingPct >= 100.0 {
			samplingText = "100% (full)"
		}
		rightLines = append(rightLines, labelStyle.Render("Current Sampling: ")+valueStyle.Render(samplingText))

		// Batches Sent/Dropped
		rightLines = append(rightLines, labelStyle.Render("Batches:   ")+
			valueStyle.Render(fmt.Sprintf("%d sent", s.bridgeStats.BatchesSent)))
		if s.bridgeStats.BatchesDropped > 0 {
			dropPct := float64(s.bridgeStats.BatchesDropped) / float64(s.bridgeStats.BatchesSent+s.bridgeStats.BatchesDropped) * 100
			warnStyle := valueStyle
			if dropPct > 10 {
				warnStyle = lipgloss.NewStyle().Foreground(s.theme.ErrorColor)
			} else if dropPct > 1 {
				warnStyle = lipgloss.NewStyle().Foreground(s.theme.WarningColor)
			}
			rightLines = append(rightLines, labelStyle.Render("           ")+
				warnStyle.Render(fmt.Sprintf("%d dropped (%.1f%%)", s.bridgeStats.BatchesDropped, dropPct)))
		}

		// Queue Depth with mini progress bar
		if s.bridgeStats.MaxQueueDepth > 0 && s.queueBar != nil {
			ratio := float64(s.bridgeStats.QueueDepth) / float64(s.bridgeStats.MaxQueueDepth)
			queueLine := labelStyle.Render("Queue:     ") +
				s.queueBar.Render(ratio) +
				valueStyle.Render(fmt.Sprintf("  %d/%d", s.bridgeStats.QueueDepth, s.bridgeStats.MaxQueueDepth))
			rightLines = append(rightLines, queueLine)
		}

		// Recent Drop Rate
		recentDropPct := float64(s.bridgeStats.RecentDropRate) / 10.0
		dropText := "0% (no throttling)"
		if recentDropPct >= 0.1 {
			if recentDropPct < 1.0 {
				dropText = fmt.Sprintf("%.1f%% (mild)", recentDropPct)
			} else {
				dropText = fmt.Sprintf("%.1f%% (throttling)", recentDropPct)
			}
		}
		rightLines = append(rightLines, labelStyle.Render("Drop Rate: ")+valueStyle.Render(dropText))

	} else if s.distributedStats != nil && s.distributedStats.TotalHunters > 0 {
		// Remote capture: show fleet health stats
		ds := s.distributedStats
		healthyStyle := lipgloss.NewStyle().Foreground(s.theme.SuccessColor)
		warningStyle := lipgloss.NewStyle().Foreground(s.theme.WarningColor)
		errorStyle := lipgloss.NewStyle().Foreground(s.theme.ErrorColor)

		// Fleet header
		rightLines = append(rightLines, titleStyle.Render("🌐 Fleet"))

		// Processors line
		procLine := labelStyle.Render("Processors:") +
			valueStyle.Render(fmt.Sprintf(" %d total", ds.TotalProcessors))
		if ds.HealthyProcessors == ds.TotalProcessors && ds.TotalProcessors > 0 {
			procLine += healthyStyle.Render(fmt.Sprintf("  ✓ %d healthy", ds.HealthyProcessors))
		} else if ds.HealthyProcessors > 0 {
			procLine += healthyStyle.Render(fmt.Sprintf("  ✓ %d", ds.HealthyProcessors))
		}
		rightLines = append(rightLines, procLine)

		// Hunters line
		hunterLine := labelStyle.Render("Hunters:   ") +
			valueStyle.Render(fmt.Sprintf(" %d total", ds.TotalHunters))
		if ds.HealthyHunters == ds.TotalHunters && ds.TotalHunters > 0 {
			hunterLine += healthyStyle.Render(fmt.Sprintf("  ✓ %d healthy", ds.HealthyHunters))
		} else {
			if ds.HealthyHunters > 0 {
				hunterLine += healthyStyle.Render(fmt.Sprintf("  ✓ %d", ds.HealthyHunters))
			}
			if ds.WarningHunters > 0 {
				hunterLine += warningStyle.Render(fmt.Sprintf("  ⚠ %d", ds.WarningHunters))
			}
			if ds.ErrorHunters > 0 {
				hunterLine += errorStyle.Render(fmt.Sprintf("  ✗ %d", ds.ErrorHunters))
			}
		}
		rightLines = append(rightLines, hunterLine)

		// Fleet health indicators (vertical, like left column)
		hi := s.healthIndicator
		if hi != nil {
			// Drop rate health
			dropLevel := diagnosticDropHealth(ds.OverallDropRate, ds.OverallDropRateAvailable)
			rightLines = append(rightLines, hi.RenderWithLabel("Drop pressure", dropLevel))

			// CPU health
			if ds.FleetCPUSources > 0 {
				cpuLevel := HealthFromRatio(ds.FleetCPUPercent/100, 0.7, 0.9, true)
				rightLines = append(rightLines, hi.RenderWithLabel("CPU", cpuLevel))
			}

			// Hunter health ratio
			if ds.TotalHunters > 0 {
				healthyRatio := float64(ds.HealthyHunters) / float64(ds.TotalHunters)
				hunterLevel := HealthFromRatio(healthyRatio, 0.9, 0.5, false)
				rightLines = append(rightLines, hi.RenderWithLabel("Hunters", hunterLevel))
			}
		}
	}

	// If no bridge stats, just return the left column
	if len(rightLines) == 0 {
		return leftColumn
	}

	// Pad columns to equal height
	leftHeight := len(leftLines)
	rightHeight := len(rightLines)
	maxHeight := leftHeight
	if rightHeight > maxHeight {
		maxHeight = rightHeight
	}

	for len(leftLines) < maxHeight {
		leftLines = append(leftLines, "")
	}
	leftColumn = strings.Join(leftLines, "\n")

	for len(rightLines) < maxHeight {
		rightLines = append(rightLines, "")
	}
	rightColumn := strings.Join(rightLines, "\n")

	// Calculate column widths - left column fixed width, right gets the rest
	leftWidth := 18 // Comfortable spacing for "✓ Throttle"
	gap := 2
	rightWidth := contentWidth - leftWidth - gap
	if rightWidth < 20 {
		rightWidth = 20 // minimum
	}

	// Style columns with fixed widths
	leftStyled := lipgloss.NewStyle().Width(leftWidth).Render(leftColumn)
	rightStyled := lipgloss.NewStyle().Width(rightWidth).Render(rightColumn)

	return lipgloss.JoinHorizontal(lipgloss.Top, leftStyled, strings.Repeat(" ", gap), rightStyled)
}

// Fragment counters have different units from packet-drop statistics. Keep
// attempts, datagram outcomes and retained gauges explicitly separate.
func fragmentDiagnosticLines(ip4 capture.IPv4DefragSnapshot, ip6 capture.IPv6DefragSnapshot) []string {
	var lines []string
	if ip4 != (capture.IPv4DefragSnapshot{}) {
		lines = append(lines,
			fmt.Sprintf("IPv4: %d fragment attempts; %s rejected attempts", ip4.ObservedFragments, fragmentRejectionCount(ip4.RejectedFragments, ip4.Rejections.Saturated)),
			fmt.Sprintf("IPv4 datagrams: %d complete, %d expired, %d evicted", ip4.CompletedDatagrams, ip4.ExpiredDatagrams, ip4.CapacityEvictions),
			fmt.Sprintf("IPv4 retained: %d datagrams, %d fragments, %d bytes", ip4.InFlightDatagrams, ip4.InFlightFragments, ip4.InFlightPayloadBytes))
		lines = appendFragmentRejectionLines(lines, "IPv4", ip4.Rejections)
	}
	if ip6 != (capture.IPv6DefragSnapshot{}) {
		lines = append(lines,
			fmt.Sprintf("IPv6: %d fragment attempts; %s rejected attempts", ip6.ObservedFragments, fragmentRejectionCount(ip6.RejectedFragments, ip6.Rejections.Saturated)),
			fmt.Sprintf("IPv6 datagrams: %d complete, %d atomic, %d expired", ip6.CompletedDatagrams, ip6.AtomicDatagrams, ip6.ExpiredDatagrams),
			fmt.Sprintf("IPv6 retained: %d slots (%d invalidated), %d fragments, %d bytes", ip6.RetainedDatagrams, ip6.PoisonedDatagrams, ip6.InFlightFragments, ip6.InFlightPayloadBytes))
		lines = appendFragmentRejectionLines(lines, "IPv6", ip6.Rejections)
	}
	return lines
}

func fragmentRejectionCount(count uint64, saturated bool) string {
	if saturated {
		return fmt.Sprintf("at least %d", count)
	}
	return fmt.Sprintf("%d", count)
}

func appendFragmentRejectionLines(lines []string, family string, counts capture.FragmentRejectionCounts) []string {
	if counts.Saturated {
		lines = append(lines, family+" rejections: saturated; counts are lower bounds")
	}
	for _, reason := range []struct {
		name  string
		count uint64
	}{
		{"malformed", counts.Malformed},
		{"overlap_conflict", counts.OverlapConflict},
		{"header_conflict", counts.HeaderConflict},
		{"terminal_conflict", counts.TerminalConflict},
		{"invalidated", counts.Invalidated},
		{"datagram_limit", counts.DatagramLimit},
		{"fragment_limit", counts.FragmentLimit},
		{"payload_limit", counts.PayloadLimit},
		{"datagram_fragment_limit", counts.DatagramFragmentLimit},
	} {
		if reason.count != 0 {
			lines = append(lines, fmt.Sprintf("%s rejection %s: %s attempts", family, reason.name, fragmentRejectionCount(reason.count, counts.Saturated)))
		}
	}
	return lines
}

// renderTUIMetrics renders the TUI process CPU and memory metrics with sparkline.
func (s *StatisticsView) renderTUIMetrics(titleStyle, labelStyle, valueStyle lipgloss.Style) string {
	var result strings.Builder

	result.WriteString(titleStyle.Render("💻 TUI Process"))
	result.WriteString("\n\n")

	if s.tuiMetrics == nil {
		result.WriteString("  No metrics available\n")
		return result.String()
	}

	// CPU percentage
	cpuStr := "N/A"
	if s.tuiMetrics.CPUPercent >= 0 {
		cpuStr = fmt.Sprintf("%.1f%%", s.tuiMetrics.CPUPercent)
	}

	// Memory RSS
	memStr := formatBytes(int64(s.tuiMetrics.MemoryRSSBytes))

	// Render metrics inline
	result.WriteString(labelStyle.Render("  CPU: "))
	result.WriteString(valueStyle.Render(fmt.Sprintf("%-8s", cpuStr)))
	result.WriteString(labelStyle.Render("  RAM: "))
	result.WriteString(valueStyle.Render(memStr))
	result.WriteString("\n\n")

	// Render CPU sparkline if we have enough samples
	if s.cpuTracker != nil && s.cpuTracker.SampleCount() > 2 {
		sparklineWidth := 30
		if s.width > 0 && s.width < 80 {
			sparklineWidth = s.width - 20
		}

		samples := s.cpuTracker.GetSamples(sparklineWidth)
		if len(samples) > 0 {
			sparkline := RenderCPUSparkline(samples, sparklineWidth, 5, s.theme, s.cpuTracker.GetPeak())
			result.WriteString(sparkline)
			result.WriteString("\n")
		}
	}

	return result.String()
}

// renderProtocolStats renders protocol-specific statistics from the active provider.
// Returns a full-width card with protocol stats in columnar layout.
func (s *StatisticsView) renderProtocolStats() string {
	if s.selectedProtocol == "HTTPS/TLS" && (s.tlsObservationsComplete || s.tlsObservations.Rows > 0) {
		counts := s.tlsObservations
		content := fmt.Sprintf("ECH offered / ClientHello: %d / %d\nScope: retained canonical TLS events\nTLS rows without ClientHello evidence: %d", counts.ECHOffered, counts.ClientHellos, counts.Unavailable)
		if s.tlsObservationsComplete {
			content = fmt.Sprintf("ECH offered / ClientHello: %d / %d\nScope: complete offline canonical analysis", counts.ECHOffered, counts.ClientHellos)
		}
		return dashboard.NewCard("TLS OBSERVATIONS", content, s.theme, dashboard.WithWidth(s.width-2)).Render()
	}
	if s.protocolRegistry == nil || s.selectedProtocol == "All" {
		return ""
	}

	provider := s.protocolRegistry.Get(s.selectedProtocol)
	if provider == nil || !provider.IsActive() {
		return ""
	}

	// Use columnar layout for medium/wide screens
	cardWidth := s.width - 2
	contentWidth := cardWidth - 2 // Card has Padding(0, 1) = 1 char each side
	var content string

	// Check if provider supports columnar rendering (VoIP)
	if voipProvider, ok := provider.(*VoIPStatsProvider); ok {
		content = voipProvider.RenderColumnar(contentWidth, s.theme)
	} else {
		content = provider.Render(contentWidth, s.theme)
	}

	// Wrap in a full-width card
	card := dashboard.NewCard("VOIP STATISTICS", content, s.theme,
		dashboard.WithIcon("📞"),
		dashboard.WithWidth(cardWidth))

	return card.Render()
}

// TLSObservationStats describes known evidence within the retained event window.
// ClientHellos counts accepted complete messages, not connections or event rows.
type TLSObservationStats struct {
	Rows, ClientHellos, ECHOffered, Unavailable uint64
}

// SetTLSObservations updates the scope-qualified TLS statistics card.
func (s *StatisticsView) SetTLSObservations(stats TLSObservationStats) {
	if !s.tlsObservationsComplete && s.tlsObservations == stats {
		return
	}
	s.tlsObservations = stats
	s.tlsObservationsComplete = false
	s.dirty = true
	s.lastRender = time.Time{}
}

// SetOfflineTLSObservations installs counters from the complete ordered runtime,
// independent of the bounded compatibility event ring.
func (s *StatisticsView) SetOfflineTLSObservations(clientHellos, echOffered uint64) {
	stats := TLSObservationStats{ClientHellos: clientHellos, ECHOffered: echOffered}
	if s.tlsObservationsComplete && s.tlsObservations == stats {
		return
	}
	s.tlsObservations = stats
	s.tlsObservationsComplete = true
	s.dirty = true
	s.lastRender = time.Time{}
}
