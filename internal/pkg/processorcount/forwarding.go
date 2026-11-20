package processorcount

import (
	"crypto/rand"
	"sync"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

const (
	forwardingDroppedBatches = iota
	forwardingDroppedPackets
	forwardingCaptureLoss
	forwardingAnalysisLoss
	forwardingQueueLoss
	forwardingUnsupportedLoss
	forwardingTransportLoss
	forwardingCounterCount
)

// ForwardingCountersOwner owns cumulative forwarding diagnostics independently
// of source capture, processing work, receipts, and exact durable loss coverage.
// A zero value safely accounts for legacy fixtures but has no qualified epoch.
// It must not be copied after first use.
type ForwardingCountersOwner struct {
	mu        sync.Mutex
	epoch     string
	values    [forwardingCounterCount]uint64
	saturated [forwardingCounterCount]bool
}

// NewForwardingCounters creates a lifetime that may be shared across upstream
// manager/router replacements. Restart creates a new diagnostic lifetime;
// recovering retained records does not reconstruct these observation counters.
func NewForwardingCounters() *ForwardingCountersOwner {
	return &ForwardingCountersOwner{epoch: rand.Text()}
}

func (o *ForwardingCountersOwner) addLocked(index int, count uint64) {
	value, overflow := counterutil.Sum(o.values[index], count)
	o.values[index] = value
	o.saturated[index] = o.saturated[index] || overflow
}

// RecordPacketDrops preserves the existing batch-attempt/product units. It
// neither infers packet delivery loss nor changes queue or transport decisions.
func (o *ForwardingCountersOwner) RecordPacketDrops(batchAttempts, packetProducts uint64) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.addLocked(forwardingDroppedBatches, batchAttempts)
	o.addLocked(forwardingDroppedPackets, packetProducts)
	return o.values[forwardingDroppedBatches]
}

// RecordEventLoss counts boundary observations, not unique event identities.
// Unknown kinds leave all counters and metadata unchanged.
func (o *ForwardingCountersOwner) RecordEventLoss(kind eventsv1.LossKind, count uint64) {
	var index int
	switch kind {
	case eventsv1.LossKind_LOSS_KIND_CAPTURE:
		index = forwardingCaptureLoss
	case eventsv1.LossKind_LOSS_KIND_ANALYSIS:
		index = forwardingAnalysisLoss
	case eventsv1.LossKind_LOSS_KIND_DISPATCH, eventsv1.LossKind_LOSS_KIND_BUFFER:
		index = forwardingQueueLoss
	case eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT:
		index = forwardingUnsupportedLoss
	case eventsv1.LossKind_LOSS_KIND_TRANSPORT:
		index = forwardingTransportLoss
	default:
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.addLocked(index, count)
}

// Snapshot returns one detached count/marker observation and never creates an
// epoch or changes accounting. Version plus a nonempty epoch qualifies zeros.
func (o *ForwardingCountersOwner) Snapshot() *management.ForwardingCounters {
	o.mu.Lock()
	defer o.mu.Unlock()
	return &management.ForwardingCounters{
		Version: Version, CounterEpoch: o.epoch,
		DroppedBatchAttempts:             o.values[forwardingDroppedBatches],
		DroppedPacketProducts:            o.values[forwardingDroppedPackets],
		CaptureEventLossObservations:     o.values[forwardingCaptureLoss],
		AnalysisEventLossObservations:    o.values[forwardingAnalysisLoss],
		QueueEventLossObservations:       o.values[forwardingQueueLoss],
		UnsupportedEventLossObservations: o.values[forwardingUnsupportedLoss],
		TransportEventLossObservations:   o.values[forwardingTransportLoss],
		DroppedBatchAttemptsSaturated:    o.saturated[forwardingDroppedBatches],
		DroppedPacketProductsSaturated:   o.saturated[forwardingDroppedPackets],
		CaptureEventLossSaturated:        o.saturated[forwardingCaptureLoss],
		AnalysisEventLossSaturated:       o.saturated[forwardingAnalysisLoss],
		QueueEventLossSaturated:          o.saturated[forwardingQueueLoss],
		UnsupportedEventLossSaturated:    o.saturated[forwardingUnsupportedLoss],
		TransportEventLossSaturated:      o.saturated[forwardingTransportLoss],
	}
}
