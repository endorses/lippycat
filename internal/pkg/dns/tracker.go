package dns

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// QueryTracker adapts original packet observations to the shared bounded DNS
// correlator. Capture owners reset or stop it; no background goroutine is owned.
type QueryTracker struct {
	packetOwner       *PacketProcessor
	currentOriginal   *packetOriginal
	mu                sync.Mutex
	correlator        *Correlator
	stopped           bool
	tcp               *nativeDNSTracker
	tcpStats          TCPTrackerStats
	nextTCPGeneration uint64
}

// TrackerConfig preserves the legacy age setting while applying the shared
// entry and logical byte bounds. CleanupInterval remains source compatible;
// observation high-water time or explicit Advance drives expiry, not a janitor.
type TrackerConfig struct {
	MaxAge          time.Duration
	CleanupInterval time.Duration
	MaxPending      int
	MaxBytes        uint64
}

func DefaultTrackerConfig() TrackerConfig {
	shared := DefaultCorrelationConfig()
	return TrackerConfig{MaxAge: shared.MaxAge, CleanupInterval: 10 * time.Second, MaxPending: shared.MaxPending, MaxBytes: shared.MaxBytes}
}
func NewQueryTracker(config TrackerConfig) (*QueryTracker, error) {
	if config.CleanupInterval < 0 {
		return nil, fmt.Errorf("DNS tracker cleanup interval must be non-negative")
	}
	core, err := NewCorrelator(CorrelationConfig{MaxAge: config.MaxAge, MaxPending: config.MaxPending, MaxBytes: config.MaxBytes})
	if err != nil {
		return nil, fmt.Errorf("create DNS query tracker: %w", err)
	}
	return &QueryTracker{correlator: core}, nil
}

// ObservePacket accepts only a completely validated DNS wire message and known
// observation scope. TCP requires the actual native connection generation; a
// capture epoch alone cannot prove which reused TCP connection supplied bytes.
// Packet-local split/coalesced TCP payloads cannot establish complete evidence.
func (qt *QueryTracker) ObservePacket(scope observationscope.Scope, packet gopacket.Packet, metadata *types.DNSMetadata, tcpGeneration ...uint64) bool {
	if qt == nil || metadata == nil {
		return false
	}
	metadata.CorrelatedQuery = false
	metadata.QueryResponseTimeMs = 0
	if !knownQueryScope(scope) || packet == nil || packet.NetworkLayer() == nil || packet.Metadata() == nil || packet.Metadata().Truncated {
		return false
	}
	if fragment, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok && (fragment.FragOffset != 0 || fragment.Flags&layers.IPv4MoreFragments != 0) {
		return false
	}
	if packet.Layer(layers.LayerTypeIPv6Fragment) != nil {
		return false
	}
	var wire []byte
	var sourcePort, destinationPort uint16
	var transport uint8
	var generation uint64
	switch layer := packet.TransportLayer().(type) {
	case *layers.UDP:
		if int(layer.Length) != len(layer.Payload)+8 {
			return false
		}
		sourcePort, destinationPort = uint16(layer.SrcPort), uint16(layer.DstPort)
		transport = 17
		wire = layer.Payload
	case *layers.TCP:
		if len(tcpGeneration) != 1 || tcpGeneration[0] == 0 || len(layer.Payload) < 2 {
			return false
		}
		if int(binary.BigEndian.Uint16(layer.Payload[:2])) != len(layer.Payload)-2 {
			return false
		}
		sourcePort, destinationPort = uint16(layer.SrcPort), uint16(layer.DstPort)
		transport = 6
		generation = tcpGeneration[0]
		wire = layer.Payload[2:]
	default:
		return false
	}
	identity, count, valid := QuestionIdentity(wire)
	if !valid || len(wire) < 12 || binary.BigEndian.Uint16(wire[:2]) != metadata.TransactionID || (wire[2]&0x80 != 0) != metadata.IsResponse || count != metadata.QuestionCount {
		return false
	}
	source, ok := netip.AddrFromSlice(packet.NetworkLayer().NetworkFlow().Src().Raw())
	if !ok {
		return false
	}
	destination, ok := netip.AddrFromSlice(packet.NetworkLayer().NetworkFlow().Dst().Raw())
	if !ok {
		return false
	}
	prefix, known := queryPacketPrefix(packet)
	if !known {
		return false
	}
	qt.mu.Lock()
	defer qt.mu.Unlock()
	if qt.stopped {
		return false
	}
	// Preserve observation-driven expiry before temporary key admission, so
	// expired entries cannot deny the workspace needed for this observation.
	if qt.packetOwner == nil {
		qt.correlator.Advance(packet.Metadata().Timestamp)
	}
	workspace := queryNamespaceWorkspace(scope, prefix)
	if !qt.correlator.reserveFraming(workspace) {
		qt.correlator.mu.Lock()
		qt.correlator.stats.CapacityRefused++
		qt.correlator.mu.Unlock()
		return false
	}
	defer qt.correlator.releaseFraming(workspace)
	namespace := queryNamespace(scope, prefix)
	input := CorrelationInput{Scope: namespace, Transport: transport, Source: netip.AddrPortFrom(source, sourcePort), Destination: netip.AddrPortFrom(destination, destinationPort), Generation: generation, ID: metadata.TransactionID, Opcode: (wire[2] >> 3) & 15, QuestionIdentity: identity, QuestionCount: count, Response: metadata.IsResponse, ObservedAt: packet.Metadata().Timestamp}
	var result CorrelationResult
	if qt.packetOwner != nil {
		input.Scope = string(binary.BigEndian.AppendUint64([]byte(namespace), capture.CapturePolicyGeneration(packet)))
		input.TimestampKnown = packetPhysicalKnown(qt.packetOwner.currentInfo)
		if !input.TimestampKnown {
			input.ObservedAt = time.Time{}
		}
		result = qt.correlator.observe(input, false)
	} else {
		result = qt.correlator.Observe(input)
	}
	if result.Correlated {
		metadata.CorrelatedQuery = true
		metadata.QueryResponseTimeMs = result.RTT.Milliseconds()
	}
	return result.Correlated
}
func knownQueryScope(scope observationscope.Scope) bool {
	if !scope.Available() || scope.NodeID() == "" {
		return false
	}
	_, indexKnown := scope.InterfaceIndex()
	_, domainKnown := scope.ObservationDomain()
	return scope.InterfaceName() != "" || scope.InputFile() != "" || indexKnown || domainKnown
}

// Legacy display entrypoints require original bytes; projected first-question
// metadata alone never supplies full question identity or transport authority.
func (qt *QueryTracker) TrackQuery(pkt *types.PacketDisplay, metadata *types.DNSMetadata) {
	if metadata == nil || metadata.IsResponse {
		return
	}
	qt.observeDisplay(pkt, metadata)
}
func (qt *QueryTracker) CorrelateResponse(pkt *types.PacketDisplay, metadata *types.DNSMetadata) bool {
	if metadata == nil || !metadata.IsResponse {
		return false
	}
	return qt.observeDisplay(pkt, metadata)
}
func (qt *QueryTracker) observeDisplay(pkt *types.PacketDisplay, metadata *types.DNSMetadata) bool {
	if metadata != nil {
		metadata.CorrelatedQuery = false
		metadata.QueryResponseTimeMs = 0
	}
	if pkt == nil || len(pkt.RawData) == 0 || pkt.NodeID == "" || pkt.Interface == "" {
		return false
	}
	scope, err := observationscope.New(observationscope.Facts{NodeID: pkt.NodeID, InterfaceName: pkt.Interface})
	if err != nil {
		return false
	}
	packet := gopacket.NewPacket(pkt.RawData, pkt.LinkType, gopacket.Default)
	if packet.ErrorLayer() != nil {
		return false
	}
	packet.Metadata().Timestamp = pkt.Timestamp
	return qt.ObservePacket(scope, packet, metadata)
}

// Advance lets a capture owner's existing live clock expire idle evidence.
// Replay callers should advance only their observation-time watermark.
func (qt *QueryTracker) Advance(now time.Time) {
	if qt == nil {
		return
	}
	qt.mu.Lock()
	defer qt.mu.Unlock()
	if !qt.stopped {
		qt.advanceTCP(now)
		qt.correlator.Advance(now)
	}
}
func (qt *QueryTracker) Reset() {
	if qt == nil {
		return
	}
	qt.mu.Lock()
	defer qt.mu.Unlock()
	qt.closeTCP()
	qt.correlator.Reset()
}
func (qt *QueryTracker) Stop() {
	if qt == nil {
		return
	}
	qt.mu.Lock()
	defer qt.mu.Unlock()
	qt.stopped = true
	qt.closeTCP()
	qt.correlator.Reset()
}
func (qt *QueryTracker) Stats() TrackerStats {
	if qt == nil {
		return TrackerStats{}
	}
	qt.mu.Lock()
	defer qt.mu.Unlock()
	shared := qt.correlator.Stats()
	return TrackerStats{PendingQueries: shared.Pending, Correlation: shared, TCP: qt.tcpStats, RetainedBytes: shared.Bytes + qt.correlator.framingBytes()}
}

type TrackerStats struct {
	PendingQueries int
	TCP            TCPTrackerStats
	RetainedBytes  uint64
	Correlation    CorrelationStats
}

// QueryInfo represents information about a pending or completed DNS query.
type QueryInfo struct {
	TransactionID     uint16
	QueryName         string
	QueryType         string
	QueryTimestamp    time.Time
	ResponseTimestamp time.Time
	ResponseTimeMs    int64
	ResponseCode      string
	AnswerCount       int
	Correlated        bool
	SrcIP             string
	DstIP             string
	ServerIP          string
}

// QueryAggregator tracks DNS queries and their statistics.
type QueryAggregator struct {
	mu      sync.RWMutex
	queries map[string]*QueryStats // Key: domain name
	maxSize int
}

// QueryStats holds statistics for a domain.
type QueryStats struct {
	Domain            string
	QueryCount        int64
	ResponseCount     int64
	NXDomainCount     int64
	ServerFailCount   int64
	TotalResponseTime time.Duration
	LastSeen          time.Time
	UniqueClients     map[string]struct{}
	RecordTypes       map[string]int64
}

// NewQueryAggregator creates a new query aggregator.
func NewQueryAggregator(maxSize int) *QueryAggregator {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &QueryAggregator{
		queries: make(map[string]*QueryStats),
		maxSize: maxSize,
	}
}

// RecordQuery records a DNS query for aggregation.
func (qa *QueryAggregator) RecordQuery(metadata *types.DNSMetadata, clientIP string) {
	if metadata == nil || metadata.QueryName == "" {
		return
	}

	qa.mu.Lock()
	defer qa.mu.Unlock()

	stats, exists := qa.queries[metadata.QueryName]
	if !exists {
		if len(qa.queries) >= qa.maxSize {
			// Simple eviction: remove oldest entry
			var oldestKey string
			var oldestTime time.Time
			for k, v := range qa.queries {
				if oldestKey == "" || v.LastSeen.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.LastSeen
				}
			}
			delete(qa.queries, oldestKey)
		}
		stats = &QueryStats{
			Domain:        metadata.QueryName,
			UniqueClients: make(map[string]struct{}),
			RecordTypes:   make(map[string]int64),
		}
		qa.queries[metadata.QueryName] = stats
	}

	if metadata.IsResponse {
		stats.ResponseCount++
		if metadata.CorrelatedQuery {
			stats.TotalResponseTime += time.Duration(metadata.QueryResponseTimeMs) * time.Millisecond
		}
		switch metadata.ResponseCode {
		case "NXDOMAIN":
			stats.NXDomainCount++
		case "SERVFAIL":
			stats.ServerFailCount++
		}
	} else {
		stats.QueryCount++
		if clientIP != "" {
			stats.UniqueClients[clientIP] = struct{}{}
		}
	}

	if metadata.QueryType != "" {
		stats.RecordTypes[metadata.QueryType]++
	}
	stats.LastSeen = time.Now()
}

// GetTopDomains returns the top N queried domains.
func (qa *QueryAggregator) GetTopDomains(n int) []QueryStats {
	qa.mu.RLock()
	defer qa.mu.RUnlock()

	// Collect all stats
	allStats := make([]QueryStats, 0, len(qa.queries))
	for _, stats := range qa.queries {
		allStats = append(allStats, *stats)
	}

	// Sort by query count (simple selection for top N)
	for i := 0; i < n && i < len(allStats); i++ {
		maxIdx := i
		for j := i + 1; j < len(allStats); j++ {
			if allStats[j].QueryCount > allStats[maxIdx].QueryCount {
				maxIdx = j
			}
		}
		allStats[i], allStats[maxIdx] = allStats[maxIdx], allStats[i]
	}

	if n > len(allStats) {
		n = len(allStats)
	}
	return allStats[:n]
}

// queryCaptureClock maps elapsed local live time onto capture time. Replay does
// not use this clock. Old reordered observations cannot move its anchor back or
// continually postpone expiry; Correlator separately preserves expiry highwater.
type queryCaptureClock struct{ observed, received time.Time }

func (c *queryCaptureClock) Observe(at, received time.Time) {
	if !at.IsZero() && at.After(c.observed) {
		c.observed, c.received = at, received
	}
}
func (c *queryCaptureClock) At(now time.Time) time.Time {
	if c.observed.IsZero() || c.received.IsZero() {
		return time.Time{}
	}
	elapsed := now.Sub(c.received)
	if elapsed < 0 {
		elapsed = 0
	}
	return c.observed.Add(elapsed)
}
