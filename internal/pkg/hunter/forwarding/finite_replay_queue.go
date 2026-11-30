//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

// FiniteReplayQueue belongs to one finite capture run. It shares the bounded
// batch channel across joined sender generations. One dequeued head may also
// wait here for a successor if the old sender never attempted Send.
type FiniteReplayQueue struct {
	batches       chan *pipeline.PacketBatch
	incomplete    atomic.Bool
	sending       atomic.Bool
	mu            sync.Mutex
	unsent        *pipeline.PacketBatch
	holding       *packetqueuetelemetry.HoldingToken
	productionErr error
	dequeued      chan struct{}
}

func NewFiniteReplayQueue(batches chan *pipeline.PacketBatch) *FiniteReplayQueue {
	return &FiniteReplayQueue{batches: batches}
}

func (q *FiniteReplayQueue) dequeueChanges() <-chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.dequeued == nil {
		q.dequeued = make(chan struct{})
	}
	return q.dequeued
}

func (q *FiniteReplayQueue) notifyDequeue() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.dequeued != nil {
		close(q.dequeued)
		q.dequeued = nil
	}
}

func (q *FiniteReplayQueue) enqueue(ctx context.Context, batch *pipeline.PacketBatch) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case q.batches <- batch:
		return true
	}
}

func (q *FiniteReplayQueue) takePending() *pipeline.PacketBatch {
	q.mu.Lock()
	defer q.mu.Unlock()
	batch := q.unsent
	q.holding.Close()
	q.unsent = nil
	q.holding = nil
	return batch
}

func (q *FiniteReplayQueue) preservePending(batch *pipeline.PacketBatch, holding *packetqueuetelemetry.HoldingToken) {
	q.mu.Lock()
	q.unsent = batch
	q.holding = holding
	q.mu.Unlock()
}

// DiscardPending releases the unsent sender head after every producer and
// sender has joined. The capture run still owns the supplied batch channel.
func (q *FiniteReplayQueue) DiscardPending() uint64 {
	batch := q.takePending()
	if batch == nil {
		return 0
	}
	q.incomplete.Store(true)
	releasePayloads(batch.Packets)
	return uint64(len(batch.Packets))
}

// Incomplete reports failed production, abandonment or uncertain transport
// handoffs for this run, including outcomes from a retired generation.
func (q *FiniteReplayQueue) Incomplete() bool {
	return q.incomplete.Load()
}

func (q *FiniteReplayQueue) deliveryError() error {
	if !q.Incomplete() {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.productionErr != nil {
		return errors.Join(ErrDeliveryIncomplete, q.productionErr)
	}
	return ErrDeliveryIncomplete
}

// Retain the first production error while allowing already accepted work to
// drain. Neither a later failure nor a new sender clears this outcome.
func (m *Manager) markFiniteReplayProductionIncomplete(err error) {
	queue := m.config.FiniteReplayQueue
	if queue == nil || m.config.ExternalProducer {
		return
	}
	queue.mu.Lock()
	defer queue.mu.Unlock()
	if queue.productionErr == nil {
		queue.productionErr = err
	}
	queue.incomplete.Store(true)
}

func (m *Manager) markDeliveryIncomplete() {
	m.deliveryIncomplete.Store(true)
	if queue := m.config.FiniteReplayQueue; queue != nil {
		queue.incomplete.Store(true)
	}
}

func encodeFiniteReplayBatch(batch *pipeline.PacketBatch, stream data.DataService_StreamPacketsClient) (*data.PacketBatch, error) {
	version := packetwire.PeerOfflineProvenanceVersion(stream)
	if version != packetwire.OfflineProvenanceVersion {
		return nil, packetwire.ErrOfflineProvenanceUnsupported
	}
	wire, err := grpcadapter.ToPacketBatchWithOfflineProvenance(batch)
	if err != nil {
		return nil, err
	}
	for i, packet := range wire.Packets {
		if packet == nil || packet.OfflineProvenance == nil {
			return nil, fmt.Errorf("finite replay packet %d has no original file provenance", i)
		}
	}
	if err := packetwire.ValidateBatchRepresentations(wire, packetwire.PeerPacketViewProfile(stream), version); err != nil {
		return nil, err
	}
	return wire, nil
}
