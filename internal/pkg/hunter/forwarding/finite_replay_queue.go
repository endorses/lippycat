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
	batch.ReleaseForwardingPayload()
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

type reliableFiniteProductionFault struct{ cause error }

func (m *Manager) reliableFiniteProducer() bool {
	return m.config.BatchSink != nil && (m.config.PreserveFragmentOriginals || m.config.PreserveTCPOriginals)
}

func (m *Manager) usesFinitePublication() bool {
	return m.config.FiniteReplayQueue != nil || m.reliableFiniteProducer()
}

// ReliableFiniteProductionError reports a product that never reached the
// spool. Read it after joining both the producer and accepted custody work.
func (m *Manager) ReliableFiniteProductionError() error {
	if failure := m.reliableProductionFault.Load(); failure != nil {
		return fmt.Errorf("reliable finite packet production incomplete: %w", failure.cause)
	}
	return nil
}

// Retain the first production error while allowing already accepted work to
// drain. Neither a later failure nor a new sender clears this outcome.
func (m *Manager) markFiniteReplayProductionIncomplete(err error) {
	queue := m.config.FiniteReplayQueue
	if m.config.ExternalProducer {
		return
	}
	if queue == nil {
		if m.reliableFiniteProducer() {
			m.reliableProductionFault.CompareAndSwap(nil, &reliableFiniteProductionFault{cause: err})
		}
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

func (c Config) offlineTCPOriginalsVersion() uint32 {
	if c.PreserveFragmentedTCPOriginals {
		return packetwire.OfflineTCPFragmentOriginalsVersion
	}
	if c.PreserveTCPOriginals {
		return packetwire.OfflineTCPOriginalsVersion
	}
	return 0
}

func encodeFiniteReplayBatch(preserveFragments bool, requiredTCPVersion uint32, batch *pipeline.PacketBatch, stream data.DataService_StreamPacketsClient) (*data.PacketBatch, error) {
	version := packetwire.PeerOfflineProvenanceVersion(stream)
	if version != packetwire.OfflineProvenanceVersion {
		return nil, packetwire.ErrOfflineProvenanceUnsupported
	}
	var fragments uint32
	if peer, ok := stream.(interface{ FragmentOriginalsVersion() uint32 }); ok {
		fragments = peer.FragmentOriginalsVersion()
	}
	var recipeVersion uint32
	if peer, ok := stream.(interface{ FragmentViewRecipeVersion() uint32 }); ok {
		recipeVersion = peer.FragmentViewRecipeVersion()
	}
	var tcpVersion uint32
	if peer, ok := stream.(interface{ OfflineTCPOriginalsVersion() uint32 }); ok {
		tcpVersion = peer.OfflineTCPOriginalsVersion()
	}
	if requiredTCPVersion != 0 {
		if tcpVersion != requiredTCPVersion || preserveFragments || fragments != 0 || recipeVersion != 0 ||
			packetwire.PeerPacketViewProfile(stream) != packetwire.OriginalPacketViewProfile {
			return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
		}
		return grpcadapter.ToPacketBatchWithOfflineTCPOriginalsForVersion(batch, requiredTCPVersion)
	}
	if tcpVersion != 0 {
		return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	for _, packet := range batch.Packets {
		if packet != nil && (len(packet.TCPOriginals) != 0 || len(packet.TCPOriginalOrdinals) != 0 || len(packet.TCPOriginalFragmentCompletions) != 0) {
			return nil, packetwire.ErrOfflineTCPOriginalsUnsupported
		}
	}
	var wire *data.PacketBatch
	var err error
	if preserveFragments {
		if fragments != packetwire.FragmentOriginalsVersion {
			return nil, packetwire.ErrFragmentOriginalsUnsupported
		}
		wire, err = grpcadapter.ToPacketBatchWithOfflineFragmentViews(batch, recipeVersion)
	} else {
		if fragments != 0 || recipeVersion != 0 {
			return nil, packetwire.ErrFragmentOriginalsUnsupported
		}
		for _, packet := range batch.Packets {
			if packet != nil && packet.FragmentOriginals != nil {
				return nil, packetwire.ErrFragmentOriginalsUnsupported
			}
		}
		wire, err = grpcadapter.ToPacketBatchWithOfflineProvenance(batch)
	}
	if err != nil {
		return nil, err
	}
	for i, packet := range wire.Packets {
		if packet == nil || packet.OfflineProvenance == nil {
			return nil, fmt.Errorf("finite replay packet %d has no original file provenance", i)
		}
		if preserveFragments && packet.OfflineProvenance.Representation == uint32(packetwire.OfflineDerivedRepresentative) && packet.OfflineFragmentOriginals == nil {
			return nil, fmt.Errorf("finite replay packet %d has no physical records for derived bytes: %w", i, packetwire.ErrFragmentOriginalsUnsupported)
		}
	}
	view := packetwire.PeerPacketViewProfile(stream)
	if preserveFragments {
		err = packetwire.ValidateBatchWithOfflineFragmentViews(wire, view, recipeVersion)
	} else {
		err = packetwire.ValidateBatchRepresentations(wire, view, version)
	}
	if err != nil {
		return nil, err
	}
	return wire, nil
}

// Revalidate the exact direct evidence after logical selection. Another
// surviving SIP association can still authorize its synthesized message.
func (m *Manager) projectIndependentTCPSelection(packet *pipeline.PacketEnvelope) {
	local := packet.LocalSelection
	if matcher, ok := m.applicationFilter.(localSelectionMatcher); ok && local != nil && len(local.Direct) != 0 && !packet.HasCaptureEvidence() {
		if selected, ids, _ := matcher.CurrentLocalSelection(&pipeline.LocalSelectionProof{Direct: local.Direct}); selected {
			packet.DirectMatchedFilterIDs = ids
			packet.InheritedMatchedFilterIDs = nil
			packet.MatchedFilterIDs = append(packet.MatchedFilterIDs[:0], ids...)
			return
		}
	}
	packet.TCPOriginals = nil
	packet.TCPOriginalOrdinals = nil
	packet.TCPOriginalFragmentCompletions = nil
	packet.LiveTCPProvenance = nil
}

// The payload lease continues to own the local IP reassembly backing while
// packet metadata can reference it. This profile transports TCP membership.
func (m *Manager) stripLocalReplayFragmentBacking(packet *pipeline.PacketEnvelope) {
	if m.config.PreserveFragmentedTCPOriginals && packet.Source.Kind == pipeline.SourcePCAPReplay {
		packet.FragmentOriginals = nil
	}
}

// Revalidate the independent alternative when the original proof used
// inheritance. The version 1 representation can retain the complete datagram
// with independent selection after removing attribution it cannot carry.
// localSelectionDecision has already validated the full incoming envelope.
func (m *Manager) projectIndependentFragmentSelection(packet *pipeline.PacketEnvelope) bool {
	inherited := packet.HasCaptureEvidence() || len(packet.InheritedMatchedFilterIDs) != 0
	local := packet.LocalSelection
	if local == nil {
		return !inherited
	}
	if !inherited && len(local.Owners) == 0 && local.RemoteMedia == ([32]byte{}) && local.RemoteSignalling == nil && local.LearnedBindings == ([32]byte{}) && !local.LearnedMediaProof && len(local.RADIUSInherited) == 0 {
		return true
	}
	if local.SourcePolicy == ([32]byte{}) || local.SourcePolicy != m.config.SignallingSelectionToken {
		matcher, ok := m.applicationFilter.(localSelectionMatcher)
		if !ok || len(local.Direct) == 0 {
			return false
		}
		selected, _, _ := matcher.CurrentLocalSelection(&pipeline.LocalSelectionProof{Direct: local.Direct})
		if !selected {
			return false
		}
	}
	packet.CaptureSelectionProof = nil
	packet.ClearLearnedCaptureEvidence()
	packet.InheritedMatchedFilterIDs = nil
	packet.MatchedFilterIDs = append(packet.MatchedFilterIDs[:0], packet.DirectMatchedFilterIDs...)
	// An explicitly required capture policy also owns the projected result.
	return (SelectionValidator{&m.config, m.applicationFilter}).validCaptureEvidence(packet)
}
