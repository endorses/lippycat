package eventforwarding

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// Sink connects the shared event dispatcher to the durable forwarding client.
// The dispatcher assigns immutable identity before HandleEvent is called. This
// sink deliberately accepts normalized events only; raw packet bytes have no
// representation on this path.
type Sink struct {
	// Mutators retain one operation owner through synchronous notification.
	// Read-only snapshots use mu alone and can run from a loss callback.
	operationMu             sync.Mutex
	mu                      sync.Mutex
	client                  *Client
	nextBatchSequence       uint64
	semanticProfileRevision uint32
	pendingLosses           []*eventsv1.EventLoss
	failed                  error
	countOnlyOverflow       bool
	lossNotifications       []lossNotification
}

type lossNotification struct {
	kind  eventsv1.LossKind
	count uint64
}

func (s *Sink) lockOperation() {
	s.operationMu.Lock()
	s.mu.Lock()
}

func (s *Sink) unlockOperation() {
	notifications := s.lossNotifications
	s.lossNotifications = nil
	s.mu.Unlock()
	defer s.operationMu.Unlock()
	for _, notification := range notifications {
		s.client.reportLoss(notification.kind, notification.count)
	}
}

func (s *Sink) queueLossNotification(kind eventsv1.LossKind, count uint64) {
	if count > 0 && s.client.config.OnLoss != nil {
		s.lossNotifications = append(s.lossNotifications, lossNotification{kind: kind, count: count})
	}
}

type fatalForwardingError struct{ err error }

var errBatchSequenceExhausted = errors.New("event forwarding batch sequence is exhausted; rotate the producer session")
var errPendingLossCountOverflow = errors.New("pending count-only event loss exceeds uint64")

func (e *fatalForwardingError) Error() string {
	return fmt.Sprintf("event forwarding stopped: %v", e.err)
}
func (e *fatalForwardingError) Unwrap() error         { return e.err }
func (*fatalForwardingError) TerminalSinkError() bool { return true }

// NewSink attaches the sole producer sink for this client lifetime. Recovery or
// producer replacement constructs a new client; reattachment would hide local
// pending losses and duplicate the batch-sequence owner.
func NewSink(client *Client, firstBatchSequence uint64, semanticProfileRevision uint32) (*Sink, error) {
	if client == nil {
		return nil, fmt.Errorf("new event forwarding sink: client is required")
	}
	if firstBatchSequence == 0 {
		firstBatchSequence = 1
	}
	sink := &Sink{client: client, nextBatchSequence: firstBatchSequence, semanticProfileRevision: semanticProfileRevision}
	client.diagnosticMu.Lock()
	if client.diagnosticSink != nil {
		client.diagnosticMu.Unlock()
		return nil, errors.New("event forwarding client already owns a producer sink")
	}
	client.diagnosticSink = sink
	client.diagnosticMu.Unlock()
	return sink, nil
}

// SetAcceptedKinds shares the sink admission lock with capability changes.
func (s *Sink) SetAcceptedKinds(kinds []eventsv1.EventKind) error {
	s.lockOperation()
	defer s.unlockOperation()
	return s.client.SetAcceptedKinds(kinds)
}

func (s *Sink) HandleEvent(_ context.Context, event events.Event) error {
	if event == nil {
		return fmt.Errorf("forward event: nil event")
	}
	s.lockOperation()
	defer s.unlockOperation()
	s.client.kindsMu.RLock()
	defer s.client.kindsMu.RUnlock()
	if s.failed != nil {
		s.retainFailedEventLocked(event)
		return &fatalForwardingError{err: s.failed}
	}
	env := event.Envelope()
	if env.NodeID != s.client.config.SourceNodeID || env.ProducerSessionID != s.client.config.ProducerSessionID || env.EventSequence == 0 {
		return fmt.Errorf("forward event: missing or mismatched assigned producer identity")
	}
	// Queue overflow can be observed before older buffered events reach this
	// sink. Keep future omissions out of the current batch: advertising them
	// would advance the receiver past events that are still queued.
	ready, future := splitPendingLosses(s.pendingLosses, env.EventSequence)
	s.pendingLosses = ready
	defer func() { s.appendPendingLossesLocked(future) }()
	if len(s.pendingLosses) > 0 {
		// Local coverage can exceed a wire batch's collection limit. Adopt it
		// durably before encoding the event so the spool can split carriers
		// without misclassifying an otherwise valid event as unsupported.
		retention, retainErr := s.client.retainLosses(s.pendingLosses)
		if retention.Committed {
			s.pendingLosses = nil
		}
		if retainErr = nonCleanupError(retainErr); retainErr != nil {
			s.retainFailedEventLocked(event)
			return s.failLocked(retainErr)
		}
		if !retention.Committed {
			s.retainFailedEventLocked(event)
			return s.failLocked(errors.New("retain queued event losses: spool made no progress"))
		}
	}
	blocked, accessErr := s.client.destinationBlocked()
	if accessErr != nil {
		s.retainFailedEventLocked(event)
		return s.failLocked(accessErr)
	}
	if blocked {
		return s.retainBlockedEventLocked(event)
	}
	var batch *eventsv1.ProtocolEventBatch
	var omission eventsv1.LossKind
	kind, known := protoadapter.WireKind(event.Kind())
	if !known || !s.client.supportsKindLocked(kind) {
		omission = eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT
	} else {
		var err error
		stats := &eventsv1.EventBatchStats{Losses: cloneLosses(s.pendingLosses)}
		batch, err = protoadapter.ToProtoBatch(env.NodeID, env.ProducerSessionID, s.nextBatchSequence, []events.Event{event}, stats, s.semanticProfileRevision)
		if err != nil {
			omission = eventsv1.LossKind_LOSS_KIND_TRANSPORT
		}
	}
	if omission != eventsv1.LossKind_LOSS_KIND_UNSPECIFIED {
		// Preserve the assigned sequence when the peer lacks the kind or the
		// transport encoder refuses a supported event.
		s.queueLossNotification(omission, 1)
		loss := &eventsv1.EventLoss{
			Kind: omission, Count: 1,
			SourceNodeId: env.NodeID, ProducerSessionId: env.ProducerSessionID,
			EventSequenceRanges: []*eventsv1.SequenceRange{{First: env.EventSequence, Last: env.EventSequence}},
		}
		retention, retainErr := s.client.retainLosses(append(cloneLosses(s.pendingLosses), loss))
		if retention.Committed {
			s.pendingLosses = nil
			if retainErr = nonCleanupError(retainErr); retainErr != nil {
				return s.failLocked(retainErr)
			}
			if retainErr = s.flushRequiredPendingLossesLocked(); retainErr != nil {
				return s.failLocked(retainErr)
			}
			return nil
		}
		s.pendingLosses = append(s.pendingLosses, loss)
		if retainErr != nil {
			return s.failLocked(retainErr)
		}
		return nil
	}
	for {
		result, enqueueErr := s.client.enqueueWithReporter(batch, s.queueLossNotification)
		if errors.Is(enqueueErr, eventspool.ErrDestinationBlocked) {
			return s.retainBlockedEventLocked(event)
		}
		if result.Rejection == eventspool.RejectionPendingLossFlush {
			terminalCoverageRetained := false
			if s.nextBatchSequence == ^uint64(0) {
				// The final batch sequence can carry only a bounded prefix of the
				// durable losses. Before consuming it, durably classify the current
				// event and any deferred future omissions as lost. Otherwise sequence
				// exhaustion would leave them only in this process's memory.
				s.retainFailedEventLocked(event)
				s.appendPendingLossesLocked(future)
				future = nil
				retention, retainErr := s.client.retainLosses(s.pendingLosses)
				if retention.Committed {
					s.pendingLosses = nil
					terminalCoverageRetained = true
				}
				if retainErr = nonCleanupError(retainErr); retainErr != nil {
					return s.failLocked(retainErr)
				}
				if !retention.Committed {
					return s.failLocked(errors.New("retain final event loss: spool made no progress"))
				}
			}
			flushResult, flushErr := s.client.flushPendingLossesWithReporter(s.nextBatchSequence, s.semanticProfileRevision, s.queueLossNotification)
			if flushResult.Stored {
				flushErr = s.applyCarrierResult(flushResult, flushErr)
				if flushErr != nil {
					if !terminalCoverageRetained {
						s.retainFailedEventLocked(event)
					}
					return s.failLocked(flushErr)
				}
				if s.failed != nil {
					if !terminalCoverageRetained {
						s.retainFailedEventLocked(event)
					}
					return &fatalForwardingError{err: s.failed}
				}
				batch.BatchSequence = s.nextBatchSequence
				continue
			}
			if !terminalCoverageRetained {
				s.retainFailedEventLocked(event)
			}
			if flushErr == nil {
				flushErr = errors.New("flush pending event losses: spool made no progress")
			}
			return s.failLocked(flushErr)
		}
		err := s.applyEnqueueResult(result, enqueueErr)
		if err != nil {
			if !result.Stored && result.Rejection == eventspool.RejectionNone {
				s.retainFailedEventLocked(event)
			}
			return s.failLocked(err)
		}
		if s.failed != nil {
			// The current event is durably stored in the final usable batch. Stop
			// future admission without reporting this event as lost.
			return nil
		}
		if err = s.flushRequiredPendingLossesLocked(); err != nil {
			return s.failLocked(err)
		}
		return nil
	}
}

// A dispatcher may have assigned an event before access was blocked. Retain its
// exact omission without poisoning this sink's later authenticated re-enable.
func (s *Sink) retainBlockedEventLocked(event events.Event) error {
	s.retainLostEventLocked(event, eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION)
	retention, err := s.client.retainLosses(s.pendingLosses)
	if retention.Committed {
		s.pendingLosses = nil
	}
	if err = nonCleanupError(err); err != nil {
		return s.failLocked(err)
	}
	if !retention.Committed {
		return s.failLocked(errors.New("retain blocked event loss: spool made no progress"))
	}
	if s.failed != nil {
		return &fatalForwardingError{err: s.failed}
	}
	return nil
}

func (s *Sink) flushRequiredPendingLossesLocked() error {
	if s.failed != nil {
		return s.failed
	}
	for {
		required, err := s.client.pendingLossesRequireFlush(s.nextBatchSequence, s.semanticProfileRevision)
		if err != nil || !required {
			return err
		}
		result, flushErr := s.client.flushPendingLossesWithReporter(s.nextBatchSequence, s.semanticProfileRevision, s.queueLossNotification)
		if result.Stored {
			if flushErr = s.applyCarrierResult(result, flushErr); flushErr != nil {
				return flushErr
			}
			if s.failed != nil {
				return nil
			}
			continue
		}
		if flushErr != nil {
			return flushErr
		}
		return errors.New("flush pending event losses: spool made no progress")
	}
}

func (s *Sink) failLocked(err error) error {
	if s.failed == nil {
		s.failed = err
	}
	return &fatalForwardingError{err: err}
}

func (s *Sink) retainFailedEventLocked(event events.Event) {
	s.retainLostEventLocked(event, eventsv1.LossKind_LOSS_KIND_TRANSPORT)
}

func (s *Sink) retainLostEventLocked(event events.Event, kind eventsv1.LossKind) {
	if event == nil {
		return
	}
	env := event.Envelope()
	if env.NodeID != s.client.config.SourceNodeID || env.ProducerSessionID != s.client.config.ProducerSessionID || env.EventSequence == 0 {
		return
	}
	s.queueLossNotification(kind, 1)
	s.appendPendingLossLocked(&eventsv1.EventLoss{
		Kind: kind, Count: 1,
		SourceNodeId: env.NodeID, ProducerSessionId: env.ProducerSessionID,
		EventSequenceRanges: []*eventsv1.SequenceRange{{First: env.EventSequence, Last: env.EventSequence}},
	})
}

// splitPendingLosses returns independent coverage before and after the event
// currently being handled. A dropped event cannot be that current event.
func splitPendingLosses(losses []*eventsv1.EventLoss, sequence uint64) (ready, future []*eventsv1.EventLoss) {
	for _, loss := range cloneLosses(losses) {
		if count := countOnlyLoss(loss); count > 0 {
			ready = append(ready, &eventsv1.EventLoss{Kind: loss.Kind, Count: count, SourceNodeId: loss.SourceNodeId, ProducerSessionId: loss.ProducerSessionId})
		}
		for _, r := range loss.GetEventSequenceRanges() {
			appendRange := func(target *[]*eventsv1.EventLoss, first, last uint64) {
				*target = append(*target, &eventsv1.EventLoss{
					Kind: loss.Kind, SourceNodeId: loss.SourceNodeId, ProducerSessionId: loss.ProducerSessionId,
					Count: last - first + 1, EventSequenceRanges: []*eventsv1.SequenceRange{{First: first, Last: last}},
				})
			}
			if r.GetFirst() < sequence {
				appendRange(&ready, r.GetFirst(), min(r.GetLast(), sequence-1))
			}
			if r.GetLast() >= sequence {
				appendRange(&future, max(r.GetFirst(), sequence), r.GetLast())
			}
		}
	}
	return ready, future
}

func (s *Sink) appendPendingLossLocked(loss *eventsv1.EventLoss) {
	s.appendPendingLossesLocked([]*eventsv1.EventLoss{loss})
}

func (s *Sink) appendPendingLossesLocked(losses []*eventsv1.EventLoss) {
	if len(losses) == 0 {
		return
	}
	// Dispatcher admission and per-sink queue drops may arrive in different
	// sequence order. Sort before merging so earlier, disjoint ranges are never
	// mistaken for overlap, and preserve both ends of overlapping coverage.
	for _, loss := range losses {
		if count := countOnlyLoss(loss); count > 0 && !s.countOnlyOverflow {
			s.pendingLosses = append(s.pendingLosses, &eventsv1.EventLoss{Kind: loss.Kind, Count: count, SourceNodeId: loss.SourceNodeId, ProducerSessionId: loss.ProducerSessionId})
		}
		for _, r := range loss.GetEventSequenceRanges() {
			s.pendingLosses = append(s.pendingLosses, &eventsv1.EventLoss{
				Kind: loss.Kind, SourceNodeId: loss.SourceNodeId, ProducerSessionId: loss.ProducerSessionId,
				Count:               r.GetLast() - r.GetFirst() + 1,
				EventSequenceRanges: []*eventsv1.SequenceRange{{First: r.GetFirst(), Last: r.GetLast()}},
			})
		}
	}
	sort.Slice(s.pendingLosses, func(i, j int) bool {
		a, b := s.pendingLosses[i], s.pendingLosses[j]
		if a.SourceNodeId != b.SourceNodeId {
			return a.SourceNodeId < b.SourceNodeId
		}
		if a.ProducerSessionId != b.ProducerSessionId {
			return a.ProducerSessionId < b.ProducerSessionId
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return firstLossSequence(a) < firstLossSequence(b)
	})
	merged := s.pendingLosses[:0]
	for _, next := range s.pendingLosses {
		if len(merged) > 0 {
			previous := merged[len(merged)-1]
			if previous.Kind == next.Kind && previous.SourceNodeId == next.SourceNodeId && previous.ProducerSessionId == next.ProducerSessionId {
				if len(previous.EventSequenceRanges) == 0 && len(next.EventSequenceRanges) == 0 {
					// Preserve unrepresentable totals as separate observations. The
					// checked durable adoption path refuses overflow; diagnostics
					// qualify their saturated summary instead of wrapping it.
					if next.Count <= ^uint64(0)-previous.Count {
						previous.Count += next.Count
						continue
					}
					s.countOnlyOverflow = true
					if s.failed == nil {
						s.failed = errPendingLossCountOverflow
					}
				} else if len(previous.EventSequenceRanges) > 0 && len(next.EventSequenceRanges) > 0 {
					a, b := previous.EventSequenceRanges[0], next.EventSequenceRanges[0]
					if b.First <= a.Last || a.Last != ^uint64(0) && b.First == a.Last+1 {
						a.Last = max(a.Last, b.Last)
						previous.Count = a.Last - a.First + 1
						continue
					}
				}
			}
		}
		merged = append(merged, next)
	}
	clear(s.pendingLosses[len(merged):])
	s.pendingLosses = merged
}

func firstLossSequence(loss *eventsv1.EventLoss) uint64 {
	if len(loss.GetEventSequenceRanges()) == 0 {
		return 0
	}
	return loss.EventSequenceRanges[0].First
}

// Count-only observations have no event sequence to place in stream order.
// A mixed loss contains both these observations and exact allocated identities.
func countOnlyLoss(loss *eventsv1.EventLoss) uint64 {
	ranges := append([]*eventsv1.SequenceRange(nil), loss.GetEventSequenceRanges()...)
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].GetFirst() < ranges[j].GetFirst() })
	var covered uint64
	var first, last uint64
	for _, r := range ranges {
		if r == nil || r.First == 0 || r.Last < r.First {
			continue
		}
		if first == 0 {
			first, last = r.First, r.Last
		} else if r.First <= last || last != ^uint64(0) && r.First == last+1 {
			last = max(last, r.Last)
		} else {
			covered += last - first + 1
			first, last = r.First, r.Last
		}
	}
	if first != 0 {
		covered += last - first + 1
	}
	if loss.GetCount() > covered {
		return loss.Count - covered
	}
	return 0
}

func (s *Sink) LockDropBoundary()   { s.lockOperation() }
func (s *Sink) UnlockDropBoundary() { s.unlockOperation() }
func (s *Sink) HandleDroppedEventLocked(event events.Event, _ time.Time) {
	s.retainLostEventLocked(event, eventsv1.LossKind_LOSS_KIND_DISPATCH)
}
func (s *Sink) HandleFailedEvent(event events.Event) {
	s.lockOperation()
	defer s.unlockOperation()
	s.retainFailedEventLocked(event)
}

// HandleDroppedLosses adopts all compact loss coverage from a routing sink
// together so a concurrent flush cannot observe only some kinds.
// The router already accounts for these losses when it observes the drop.
func (s *Sink) HandleDroppedLosses(losses ...*eventsv1.EventLoss) {
	s.lockOperation()
	defer s.unlockOperation()
	s.appendPendingLossesLocked(losses)
}

func (s *Sink) applyEnqueueResult(result eventspool.EnqueueResult, err error) error {
	if result.Stored {
		if s.nextBatchSequence == ^uint64(0) {
			s.failed = errBatchSequenceExhausted
		} else {
			s.nextBatchSequence++
		}
		// Drop-oldest losses are attached to the newly stored batch by the
		// spool, so they must not be deferred to a later batch.
		s.pendingLosses = nil
		return nonCleanupError(err)
	}
	if result.Rejection != eventspool.RejectionNone {
		// Rejected batches retain their exact event and inherited loss coverage
		// durably in the spool. The next admitted batch keeps this sequence and
		// receives that coverage exactly once.
		s.pendingLosses = nil
		return handledRejectionError(err)
	}
	return err
}

// A loss carrier adopts only durable spool coverage. Local queue omissions
// remain owned by the sink until their own batch or retention commit succeeds.
func (s *Sink) applyCarrierResult(result eventspool.EnqueueResult, err error) error {
	pending := s.pendingLosses
	err = s.applyEnqueueResult(result, err)
	s.pendingLosses = pending
	return err
}

func (s *Sink) Flush(context.Context) error {
	s.lockOperation()
	defer s.unlockOperation()
	if s.failed != nil {
		return &fatalForwardingError{err: s.failed}
	}
	if len(s.pendingLosses) > 0 {
		// Persist local omissions before splitting them into bounded carriers.
		// Enqueue may request a pending-loss flush without adopting these local
		// ranges, so its rejection path must not be used to clear them.
		result, err := s.client.retainLosses(s.pendingLosses)
		if result.Committed {
			s.pendingLosses = nil
		}
		if err = nonCleanupError(err); err != nil {
			return err
		}
		if !result.Committed {
			return fmt.Errorf("flush event loss reports: spool made no progress")
		}
	}
	for s.client.spool.HasPendingLosses() {
		if s.failed != nil {
			return &fatalForwardingError{err: s.failed}
		}
		result, err := s.client.flushPendingLossesWithReporter(s.nextBatchSequence, s.semanticProfileRevision, s.queueLossNotification)
		if result.Stored {
			if err = s.applyCarrierResult(result, err); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("flush event loss reports: spool made no progress")
	}
	return nil
}
func (s *Sink) Close(ctx context.Context) error { return s.Flush(ctx) }

func nonCleanupError(err error) error {
	if errors.Is(err, eventspool.ErrDurabilityUncertain) || errors.Is(err, eventspool.ErrCheckpointRequired) {
		return err
	}
	var cleanupErr *eventspool.CleanupError
	if errors.As(err, &cleanupErr) {
		return nil
	}
	return err
}

func handledRejectionError(err error) error {
	if errors.Is(err, eventspool.ErrDurabilityUncertain) || errors.Is(err, eventspool.ErrCheckpointRequired) {
		return err
	}
	if errors.Is(err, eventspool.ErrRecordTooLarge) {
		return nil
	}
	return nonCleanupError(err)
}

func cloneLosses(input []*eventsv1.EventLoss) []*eventsv1.EventLoss {
	out := make([]*eventsv1.EventLoss, len(input))
	for i, loss := range input {
		if loss != nil {
			out[i] = &eventsv1.EventLoss{Kind: loss.Kind, Count: loss.Count, SourceNodeId: loss.SourceNodeId, ProducerSessionId: loss.ProducerSessionId}
			for _, r := range loss.EventSequenceRanges {
				if r != nil {
					out[i].EventSequenceRanges = append(out[i].EventSequenceRanges, &eventsv1.SequenceRange{First: r.First, Last: r.Last})
				}
			}
		}
	}
	return out
}

var _ events.Sink = (*Sink)(nil)
