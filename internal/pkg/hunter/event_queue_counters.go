//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/events"
)

func (h *Hunter) sampleEventQueueLosses() {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	h.sampleEventQueueLossesLocked(h.eventDispatcher)
}

// A finite finalizer can finish outside the lifecycle lock. Replacement already
// joined and sampled its old dispatcher, so a stale finalizer must not rebase
// the current observation onto that retired owner.
func (h *Hunter) sampleEventQueueLossesIfCurrent(dispatcher *events.Dispatcher) {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	if dispatcher == h.eventDispatcher {
		h.sampleEventQueueLossesLocked(dispatcher)
	}
}

// The caller holds eventMu through source selection and observation. The policy
// replacement path uses its existing write lock and samples before replacement.
func (h *Hunter) sampleEventQueueLossesLocked(dispatcher *events.Dispatcher) {
	if dispatcher == nil {
		return
	}
	h.eventLossMu.Lock()
	defer h.eventLossMu.Unlock()
	h.observeEventQueueLossesLocked(dispatcher, dispatcher.Stats())
}

// observeEventQueueLossesLocked consumes one detached dispatcher observation. A new
// owner starts a new delta baseline, while the collector retains its cumulative
// history. Saturated observations are lower bounds, never wrapped deltas.
// The caller holds eventLossMu before taking the dispatcher snapshot.
func (h *Hunter) observeEventQueueLossesLocked(dispatcher *events.Dispatcher, snapshot events.Stats) {
	if dispatcher != h.eventLossSource {
		h.eventLossSource = dispatcher
		h.eventLossCount = 0
	}
	current, overflow := counterutil.Sum(snapshot.Dropped, snapshot.SinkDropped)
	if overflow || snapshot.CountersSaturated {
		h.statsCollector.MarkCountersSaturated()
	}
	if current > h.eventLossCount {
		h.statsCollector.IncrementQueueLoss(current - h.eventLossCount)
	}
	h.eventLossCount = current
}
