package stats

import (
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
)

// Stats contains processor statistics
type Stats struct {
	TotalHunters          uint32
	HealthyHunters        uint32
	WarningHunters        uint32
	ErrorHunters          uint32
	TotalPacketsReceived  uint64
	TotalPacketsForwarded uint64
	TotalFilters          uint32
	PacketWorkCounters    *management.PacketWorkCounters
}

// cachedStats holds incrementally updated statistics
type cachedStats struct {
	stats      Stats
	lastUpdate int64 // Unix timestamp
}

// Collector collects and caches processor statistics
type Collector struct {
	packetWorkProvider atomic.Value  // func() *management.PacketWorkCounters
	lossReportProvider atomic.Value  // func() *management.EventLossReportStatus
	noticeProvider     atomic.Value  // func() *management.DNSNoticeStats
	learnedProvider    atomic.Value  // func() *management.LearnedRuleStatus
	mediaProvider      atomic.Value  // func() *management.MediaRuleStatus
	duplicateProvider  atomic.Value  // func() *management.PacketDuplicateStatus
	rawProvider        atomic.Value  // func() *management.RawPacketStatus
	routeProvider      atomic.Value  // func() *management.RouteStatus
	cache              atomic.Value  // stores *cachedStats
	updates            atomic.Uint64 // incremented on every stats change

	packetsReceived  *atomic.Uint64
	packetsForwarded *atomic.Uint64

	processorID       string
	upstreamProcessor string // Upstream processor address (if any)
}

// NewCollector creates a new stats collector
func NewCollector(processorID string, packetsReceived, packetsForwarded *atomic.Uint64) *Collector {
	c := &Collector{
		packetsReceived:  packetsReceived,
		packetsForwarded: packetsForwarded,
		processorID:      processorID,
	}

	// Initialize cache
	c.cache.Store(&cachedStats{
		stats:      Stats{},
		lastUpdate: time.Now().Unix(),
	})

	return c
}

// UpdateHealthStats updates hunter health statistics
// Should be called with pre-calculated health stats from hunter manager
func (c *Collector) UpdateHealthStats(total, healthy, warning, errCount, totalFilters uint32) {
	// Get current cache, update, and store back (copy-on-write)
	oldCache := c.cache.Load().(*cachedStats)
	newStats := oldCache.stats // Copy current stats

	// Update hunter health stats
	newStats.TotalHunters = total
	newStats.HealthyHunters = healthy
	newStats.WarningHunters = warning
	newStats.ErrorHunters = errCount
	newStats.TotalFilters = totalFilters

	// Store updated cache
	c.cache.Store(&cachedStats{
		stats:      newStats,
		lastUpdate: time.Now().Unix(),
	})
	c.updates.Add(1)
}

// Get returns a detached observation. Qualified work counts and their legacy
// mirrors come from the same provider snapshot, including saturation metadata.
func (c *Collector) Get() Stats {
	// Lock-free read from cache (hunter health stats)
	cached := c.cache.Load().(*cachedStats)
	stats := cached.stats

	// Add atomic packet counters
	if c.packetsReceived != nil {
		stats.TotalPacketsReceived = c.packetsReceived.Load()
	}
	if c.packetsForwarded != nil {
		stats.TotalPacketsForwarded = c.packetsForwarded.Load()
	}
	if provider := c.packetWorkProvider.Load(); provider != nil {
		if get := provider.(func() *management.PacketWorkCounters); get != nil {
			stats.PacketWorkCounters = processorcount.CloneWork(get())
			if processorcount.ValidWork(stats.PacketWorkCounters) {
				stats.TotalPacketsReceived = stats.PacketWorkCounters.ProcessedPacketProducts
				stats.TotalPacketsForwarded = stats.PacketWorkCounters.UpstreamHandedOffPacketProducts
			}
		}
	}

	return stats
}

// SetUpstreamProcessor sets the upstream processor address
func (c *Collector) SetUpstreamProcessor(upstreamAddr string) {
	c.upstreamProcessor = upstreamAddr
}

// GetProto returns statistics as protobuf message
func (c *Collector) GetProto() *management.ProcessorStats {
	stats := c.Get()
	var lossReports *management.EventLossReportStatus
	if provider := c.lossReportProvider.Load(); provider != nil {
		lossReports = provider.(func() *management.EventLossReportStatus)()
	}
	var notices *management.DNSNoticeStats
	if provider := c.noticeProvider.Load(); provider != nil {
		notices = provider.(func() *management.DNSNoticeStats)()
	}
	var learned *management.LearnedRuleStatus
	if provider := c.learnedProvider.Load(); provider != nil {
		learned = provider.(func() *management.LearnedRuleStatus)()
	}
	var media *management.MediaRuleStatus
	if provider := c.mediaProvider.Load(); provider != nil {
		media = provider.(func() *management.MediaRuleStatus)()
	}
	var duplicates *management.PacketDuplicateStatus
	if provider := c.duplicateProvider.Load(); provider != nil {
		duplicates = provider.(func() *management.PacketDuplicateStatus)()
	}
	var route *management.RouteStatus
	if provider := c.routeProvider.Load(); provider != nil {
		route = provider.(func() *management.RouteStatus)()
	}
	var raw *management.RawPacketStatus
	if provider := c.rawProvider.Load(); provider != nil {
		raw = provider.(func() *management.RawPacketStatus)()
	}

	return &management.ProcessorStats{
		PacketWorkCounters:    stats.PacketWorkCounters,
		EventLossReports:      lossReports,
		DnsNotices:            notices,
		MediaRules:            media,
		LearnedRules:          learned,
		PacketDuplicates:      duplicates,
		RawPackets:            raw,
		UpstreamRoute:         route,
		TotalHunters:          stats.TotalHunters,
		HealthyHunters:        stats.HealthyHunters,
		WarningHunters:        stats.WarningHunters,
		ErrorHunters:          stats.ErrorHunters,
		TotalPacketsReceived:  stats.TotalPacketsReceived,
		TotalPacketsForwarded: stats.TotalPacketsForwarded,
		TotalFilters:          stats.TotalFilters,
		ProcessorId:           c.processorID,
		UpstreamProcessor:     c.upstreamProcessor,
	}
}

// SetPacketWorkProvider installs the processor-lifetime work owner. A nil
// provider leaves legacy atomic counters available without inventing metadata.
func (c *Collector) SetPacketWorkProvider(provider func() *management.PacketWorkCounters) {
	c.packetWorkProvider.Store(provider)
}

func (c *Collector) SetMediaRuleProvider(provider func() *management.MediaRuleStatus) {
	c.mediaProvider.Store(provider)
}
func (c *Collector) SetPacketDuplicateProvider(provider func() *management.PacketDuplicateStatus) {
	c.duplicateProvider.Store(provider)
}

func (c *Collector) SetRawPacketProvider(provider func() *management.RawPacketStatus) {
	c.rawProvider.Store(provider)
}

func (c *Collector) SetRouteProvider(provider func() *management.RouteStatus) {
	c.routeProvider.Store(provider)
}

func (c *Collector) SetLearnedRuleProvider(provider func() *management.LearnedRuleStatus) {
	c.learnedProvider.Store(provider)
}

func (c *Collector) SetDNSNoticeProvider(provider func() *management.DNSNoticeStats) {
	c.noticeProvider.Store(provider)
}

func (c *Collector) SetEventLossReportProvider(provider func() *management.EventLossReportStatus) {
	c.lossReportProvider.Store(provider)
}
