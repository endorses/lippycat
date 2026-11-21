//go:build (processor || tap || all) && li

package processor

import (
	"maps"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

func (p *Processor) populateLIDeliveryStats(dst *management.ProcessorStats) {
	if dst == nil || !p.isLIEnabled() || liDeliveryClient == nil {
		return
	}
	stats := liDeliveryClient.Stats()
	dst.LiDelivery = deliveryStatsProto(stats)
	maxAge, budget, reserved := liDeliveryClient.ResourceLimits()
	dst.LiDelivery.X3MaxAgeMs = maxAge.Milliseconds()
	dst.LiDelivery.MemoryBudgetBytes = budget
	dst.LiDelivery.ReservedMemoryBytes = reserved
	journal := liDeliveryClient.JournalStats()
	storage := liDeliveryClient.JournalStorageStatus()
	dst.LiDelivery.X2Journal = deliveryJournalStats(journal, storage)
	dst.LiDelivery.X3Journal = deliveryJournalStats(liDeliveryClient.X3JournalStats(), liDeliveryClient.X3JournalStorageStatus())
	for did, queue := range liDeliveryClient.DestinationStats() {
		dst.LiDelivery.Destinations[did.String()] = destinationDeliveryStatsProto(queue)
	}
	if liDeliveryMgr == nil {
		return
	}
	for did, conn := range liDeliveryMgr.AllStats() {
		destination := dst.LiDelivery.Destinations[did.String()]
		if destination == nil {
			destination = &management.LIDestinationDeliveryStats{}
			dst.LiDelivery.Destinations[did.String()] = destination
		}
		populateDeliveryConnectionStats(destination, conn)
	}
}

func populateDeliveryConnectionStats(destination *management.LIDestinationDeliveryStats, conn delivery.DestinationStats) {
	if destination == nil {
		return
	}
	destination.ConnectionState = conn.ConnectionState
	destination.LastConnectionError = conn.LastError
	destination.ConnectAttempts = conn.ConnectAttempts
	destination.ConnectFailures = conn.ConnectFailures
	destination.WriteErrors = conn.WriteErrors
	destination.X2Connections = conn.X2Connections
	destination.X3Connections = conn.X3Connections
	destination.X2Keepalive = deliveryKeepaliveStats(conn.X2Keepalive)
	destination.X3Keepalive = deliveryKeepaliveStats(conn.X3Keepalive)
	destination.ConnectionCounters = deliveryCounterMetadata(conn.CounterEpoch, conn.CountersSaturated)
}

func deliveryCounterMetadata(epoch string, saturated bool) *management.DiagnosticCounterMetadata {
	if epoch == "" {
		return nil
	}
	return &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch, CountersSaturated: saturated}
}

func deliveryStatsProto(stats delivery.ClientStats) *management.LIDeliveryStats {
	result := &management.LIDeliveryStats{
		X2EnqueueCalls:  stats.X2Queued,
		UncertainWrites: stats.UncertainWrites, UncertainBytes: stats.UncertainBytes,
		X3EnqueueCalls:       stats.X3Queued,
		X2Written:            stats.X2Sent,
		X3Written:            stats.X3Sent,
		X2Dropped:            stats.X2Dropped,
		X3Dropped:            stats.X3Dropped,
		Retries:              stats.Retries,
		QueueDepth:           stats.QueueDepth,
		QueueBytes:           stats.QueueBytes,
		PhysicalQueueBytes:   stats.PhysicalQueueBytes,
		DroppedBytes:         stats.DroppedBytes,
		DroppedByReason:      maps.Clone(stats.DroppedByReason),
		DroppedBytesByReason: maps.Clone(stats.DroppedBytesByReason),
		FirstDroppedUnixMs:   deliveryUnixMillis(stats.FirstDroppedAt),
		DiagnosticCounters:   deliveryCounterMetadata(stats.CounterEpoch, stats.CountersSaturated),
		Destinations:         make(map[string]*management.LIDestinationDeliveryStats),
	}
	return result
}

func destinationDeliveryStatsProto(queue delivery.DestinationDeliveryStats) *management.LIDestinationDeliveryStats {
	return &management.LIDestinationDeliveryStats{
		QueueDepth:      uint64(queue.QueueDepth),
		UncertainWrites: queue.UncertainWrites, UncertainBytes: queue.UncertainBytes,
		X2QueueBytes: queue.X2QueueBytes, X3QueueBytes: queue.X3QueueBytes,
		X2InFlightBytes: queue.X2InFlightBytes, X3InFlightBytes: queue.X3InFlightBytes,
		X2QueueByteCapacity: queue.X2QueueByteCapacity, X3QueueByteCapacity: queue.X3QueueByteCapacity,
		DroppedBytes: queue.DroppedBytes, DroppedBytesByReason: maps.Clone(queue.DroppedBytesByReason), X3Expired: queue.X3Expired,
		X2QueueCapacity:    uint64(queue.X2QueueCapacity),
		X3QueueCapacity:    uint64(queue.X3QueueCapacity),
		X2QueueDepth:       uint64(queue.X2QueueDepth),
		X3QueueDepth:       uint64(queue.X3QueueDepth),
		X2Written:          queue.X2Sent,
		X3Written:          queue.X3Sent,
		X2Dropped:          queue.X2Dropped,
		X3Dropped:          queue.X3Dropped,
		Retries:            queue.Retries,
		DroppedByReason:    maps.Clone(queue.DroppedByReason),
		OldestQueuedAgeMs:  queue.OldestQueuedAge.Milliseconds(),
		X2OldestAgeMs:      queue.X2OldestAge.Milliseconds(),
		X3OldestAgeMs:      queue.X3OldestAge.Milliseconds(),
		LastWriteUnixMs:    deliveryUnixMillis(queue.LastSuccess),
		LastQueueError:     queue.LastError,
		DiagnosticCounters: deliveryCounterMetadata(queue.CounterEpoch, queue.CountersSaturated),
		ConnectionState:    "unknown",
	}
}

func deliveryJournalStats(stats delivery.JournalStats, storage securestore.StorageStatus) *management.LIJournalStats {
	return &management.LIJournalStats{
		DiagnosticCounters: deliveryCounterMetadata(stats.CounterEpoch, stats.CountersSaturated),
		Bytes:              stats.Bytes, MaxBytes: stats.MaxBytes,
		Pending: uint64(stats.Pending), Persisted: uint64(stats.Persisted), Held: uint64(stats.Held),
		ReplayPending: uint64(stats.ReplayPending), Approved: uint64(stats.Approved), Retained: uint64(stats.Retained),
		Expired: stats.Expired, Revoked: stats.Revoked, Rejected: stats.Rejected, Uncertain: uint64(stats.Uncertain),
		LastError: storage.FaultCode, Storage: storageStatusProto(storage),
	}
}

func deliveryUnixMillis(value time.Time) int64 {
	if value.IsZero() {
		return 0
	}
	return value.UnixMilli()
}

func deliveryKeepaliveStats(stats delivery.InterfaceKeepaliveStats) *management.LIInterfaceKeepaliveStats {
	return &management.LIInterfaceKeepaliveStats{
		DiagnosticCounters: deliveryCounterMetadata(stats.CounterEpoch, stats.CountersSaturated),
		Enabled:            stats.Enabled,
		IntervalMs:         stats.TimeP1.Milliseconds(),
		TimeoutMs:          stats.TimeP2.Milliseconds(),
		LastProbeUnixMs:    deliveryUnixMillis(stats.LastSent),
		LastAckUnixMs:      deliveryUnixMillis(stats.LastValidACK),
		AckAgeMs:           stats.ACKAge.Milliseconds(),
		Sent:               stats.Sent,
		Acknowledged:       stats.Acknowledged,
		Timeouts:           stats.Timeouts,
		Disconnected:       stats.Disconnected,
		Reconnected:        stats.Reconnected,
		ReconnectReason:    stats.ReconnectReason,
	}
}
