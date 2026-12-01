//go:build processor || tap || all

package processor

import (
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"google.golang.org/protobuf/proto"
)

type rawReceiverMetric struct {
	atomic.Uint64
	saturated atomic.Bool
}

type rawReceiverCounters struct {
	mu                                    sync.RWMutex
	epoch                                 string
	committed, replayed, duplicates, late rawReceiverMetric
}

func (c *rawReceiverCounters) record(metric *rawReceiverMetric, count uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	counterutil.Add(&metric.Uint64, count, &metric.saturated)
}

// Publish both representations from one observation. Sampling an uninitialized
// owner can expose the legacy values but cannot create a new counter lifetime.
func (c *rawReceiverCounters) publishReceiverCounters(status *management.RawPacketStatus) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	status.Replayed = c.replayed.Load()
	status.Duplicates = c.duplicates.Load()
	status.Late = c.late.Load()
	if c.epoch != "" {
		status.Receiver = &management.RawPacketReceiverCounters{
			Version:                    1,
			CounterEpoch:               c.epoch,
			CheckpointedPacketProducts: status.Replayed,
			DuplicatePacketProducts:    status.Duplicates,
			LatePacketObservations:     status.Late,
			CheckpointedSaturated:      c.replayed.saturated.Load(),
			DuplicatesSaturated:        c.duplicates.saturated.Load(),
			LateSaturated:              c.late.saturated.Load(),
			CommittedPacketProducts:    proto.Uint64(c.committed.Load()),
			CommittedSaturated:         proto.Bool(c.committed.saturated.Load()),
		}
	}
}
