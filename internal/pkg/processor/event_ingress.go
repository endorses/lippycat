//go:build processor || tap || all

package processor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const defaultIngressMaxBatchBytes = protoadapter.MaxEncodedBatchBytes

var errEventWALUncertain = errors.New("event ingress WAL durability uncertain; reopen the same store for recovery")

const eventIngressRetryInterval = 10 * time.Millisecond

type EventIngressPolicy struct {
	DestinationID string
	Dispatcher    *events.Dispatcher
	Profile       string
	WALDirectory  string
	WALMaxBytes   int64
	MaxBatchBytes int
}

type ingressSession struct{ batch, event uint64 }
type ingressSessionKey struct {
	sourceNodeID      string
	producerSessionID string
}

type pendingIngressBatch struct {
	events []events.Event
	state  ingressSession
}

func ingressKey(sourceNodeID, producerSessionID string) ingressSessionKey {
	return ingressSessionKey{sourceNodeID: sourceNodeID, producerSessionID: producerSessionID}
}

type eventIngress struct {
	destinationID     string
	dispatcher        *events.Dispatcher
	enqueueBatch      func([]events.Event) bool
	profile           eventsv1.IngressProfile
	maxBatchBytes     int
	wal               *eventWAL
	lossReceipts      *lossReceiptStore
	mu                sync.Mutex
	sessions          map[ingressSessionKey]ingressSession
	delivered         map[ingressSessionKey]ingressSession
	pending           map[ingressSessionKey][]pendingIngressBatch
	retryStop         chan struct{}
	retryWG           sync.WaitGroup
	retryRunning      bool
	closed            bool
	stopRetryOnce     sync.Once
	pinRegistration   func(context.Context, *eventsv1.EventIngressOpen) (eventStreamOwner, <-chan struct{}, error)
	processingBlocked func() bool
	flowControl       func() int32
}

func newEventIngress(p EventIngressPolicy) (*eventIngress, error) {
	if p.DestinationID != "" {
		if err := eventdest.ValidateDestination(p.DestinationID); err != nil {
			return nil, err
		}
	}
	profile := eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
	if p.Profile != "" && p.Profile != "memory_only" && p.Profile != "reliable" {
		return nil, fmt.Errorf("invalid event ingress profile %q", p.Profile)
	}
	if p.Profile == "reliable" {
		profile = eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
	}
	if p.MaxBatchBytes <= 0 {
		p.MaxBatchBytes = defaultIngressMaxBatchBytes
	}
	if p.MaxBatchBytes < protoadapter.MaxEncodedBatchBytes {
		return nil, fmt.Errorf("event ingress maximum batch bytes %d is below the durable forwarding contract %d", p.MaxBatchBytes, protoadapter.MaxEncodedBatchBytes)
	}
	i := &eventIngress{
		destinationID: p.DestinationID, dispatcher: p.Dispatcher, profile: profile, maxBatchBytes: p.MaxBatchBytes,
		sessions: make(map[ingressSessionKey]ingressSession), delivered: make(map[ingressSessionKey]ingressSession),
		pending: make(map[ingressSessionKey][]pendingIngressBatch), retryStop: make(chan struct{}),
	}
	if p.Dispatcher != nil {
		i.enqueueBatch = p.Dispatcher.EnqueueBatch
	}
	if profile == eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE {
		if p.WALDirectory == "" {
			return nil, errors.New("reliable event ingress requires a WAL directory")
		}
		wal, err := openEventWALForDestination(p.WALDirectory, p.WALMaxBytes, p.DestinationID)
		if err != nil {
			return nil, err
		}
		wal.maxRecordBytes = p.MaxBatchBytes
		i.wal = wal
	}
	receipts, err := newLossReceiptStore(i.wal, p.WALMaxBytes)
	if err != nil {
		if i.wal != nil {
			err = errors.Join(err, i.wal.close())
		}
		return nil, err
	}
	i.lossReceipts = receipts
	if i.wal != nil {
		i.wal.lossReceipts = receipts
		// The file was opened before receipt ownership was acquired. A previous
		// owner may have completed its final append/reset in between; only the
		// exclusively owned size may drive recovery limits or append rollback.
		info, err := i.wal.file.Stat()
		if err != nil {
			return nil, errors.Join(err, i.wal.close())
		}
		i.wal.size = info.Size()
		if i.wal.size > i.wal.maxBytes-i.wal.receiptBytes {
			return nil, errors.Join(errors.New("recovered WAL and loss receipts exceed configured byte limit"), i.wal.close())
		}
		if p.DestinationID != "" && i.wal.size != 0 {
			i.wal.walHeaderSize = int64(len(boundIngressWALHeader(p.DestinationID)))
		}
		if err := i.wal.bindDestination(p.DestinationID); err != nil {
			return nil, errors.Join(err, i.wal.close())
		}
	}
	return i, nil
}

func (s *EventService) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	if s.ingress == nil || s.ingress.dispatcher == nil {
		return status.Error(codes.FailedPrecondition, "event ingress is unavailable")
	}
	if err := eventdest.ValidateRequest(stream.Context(), s.ingress.destinationID); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	headers := eventregistration.Confirmation(stream.Context())
	if s.ingress.destinationID != "" {
		destination, err := eventdest.ResponseHeaders(s.ingress.destinationID)
		if err != nil {
			return status.Error(codes.FailedPrecondition, err.Error())
		}
		headers = metadata.Join(headers, destination)
	}
	if len(headers) > 0 {
		if err := stream.SendHeader(headers); err != nil {
			return err
		}
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	open := first.GetOpen()
	if open == nil {
		return status.Error(codes.InvalidArgument, "first event ingress message must open a producer session")
	}
	if open.SourceNodeId == "" || open.ProducerSessionId == "" || open.EventApiMajor != 1 || open.SemanticProfileRevision != supportedEventSemanticProfile {
		return status.Error(codes.FailedPrecondition, "unsupported or incomplete event producer profile")
	}
	if open.Profile != s.ingress.profile {
		return status.Errorf(codes.FailedPrecondition, "requested ingress profile %s is unavailable; configured profile is %s", open.Profile, s.ingress.profile)
	}
	allowedKinds := make(map[events.Kind]struct{}, len(open.EventKinds))
	for _, kind := range open.EventKinds {
		domain, ok := ingressEventKind(kind)
		if !ok {
			return status.Errorf(codes.FailedPrecondition, "unsupported ingress event kind %s", kind)
		}
		allowedKinds[domain] = struct{}{}
	}
	if len(allowedKinds) == 0 {
		return status.Error(codes.FailedPrecondition, "producer profile has no event kinds")
	}
	var owner eventStreamOwner
	var retired <-chan struct{}
	if s.ingress.pinRegistration != nil {
		owner, retired, err = s.ingress.pinRegistration(stream.Context(), open)
		if err != nil {
			return err
		}
	} else if err := eventregistration.ValidateOpen(stream.Context(), nil); err != nil {
		return err
	}
	retiredErr := status.Error(codes.Aborted, "event producer registration retired")
	send, stopSend := registrationSend(stream.Context(), retired, retiredErr, stream.Send)
	defer stopSend()
	lastFlow := s.ingress.currentFlowControl()
	if err := send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: s.ingress.profile, FlowControl: lastFlow}); err != nil {
		return err
	}
	key := ingressKey(open.SourceNodeId, open.ProducerSessionId)
	// Receiving never owns Send. The owner can publish RESUME while a paused
	// producer correctly sends no payload and no ordinary request is pending.
	type receivedMessage struct {
		message *eventsv1.EventIngressMessage
		err     error
	}
	received := make(chan receivedMessage, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			message, err := stream.Recv()
			select {
			case received <- receivedMessage{message, err}:
			case <-done:
				return
			case <-stream.Context().Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	ticker := time.NewTicker(eventIngressRetryInterval)
	defer ticker.Stop()
	for {
		var msg *eventsv1.EventIngressMessage
		select {
		case <-retired:
			return retiredErr
		case result := <-received:
			if result.err != nil {
				return result.err
			}
			msg = result.message
		case <-stream.Context().Done():
			return stream.Context().Err()
		case <-ticker.C:
			if retired == nil && owner != nil {
				if err := owner(stream.Context(), func() error { return nil }); err != nil {
					return err
				}
			}
			flow := s.ingress.currentFlowControl()
			if flow != lastFlow {
				if err := send(&eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: flow}); err != nil {
					return err
				}
				lastFlow = flow
			}
			continue
		}
		batch := msg.GetBatch()
		if batch == nil {
			return status.Error(codes.InvalidArgument, "producer session is already open")
		}
		ctrl, err := s.ingress.admitRegistered(stream.Context(), owner, key, open, allowedKinds, batch)
		if err != nil {
			return err
		}
		if err := send(ctrl); err != nil {
			return err
		}
		lastFlow = ctrl.FlowControl
	}
}

func (i *eventIngress) admitRegistered(ctx context.Context, owner eventStreamOwner, key ingressSessionKey, open *eventsv1.EventIngressOpen, allowedKinds map[events.Kind]struct{}, batch *eventsv1.ProtocolEventBatch) (*eventsv1.EventIngressControl, error) {
	if proto.Size(batch) > i.maxBatchBytes {
		return nil, status.Error(codes.ResourceExhausted, "event batch exceeds processor ingress limit")
	}
	if batch.SourceNodeId != open.SourceNodeId || batch.ProducerSessionId != open.ProducerSessionId || batch.SemanticProfileRevision != open.SemanticProfileRevision {
		return nil, status.Error(codes.InvalidArgument, "event batch does not match the opened producer session")
	}
	decoded, _, err := protoadapter.DecodeBatch(batch)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid event batch: %v", err)
	}
	for _, event := range decoded {
		if len(allowedKinds) != 0 {
			if _, ok := allowedKinds[event.Kind()]; !ok {
				return nil, status.Errorf(codes.PermissionDenied, "event kind %s was not negotiated", event.Kind())
			}
		}
	}
	if len(decoded) > i.dispatcher.QueueCapacity() {
		return nil, status.Errorf(
			codes.ResourceExhausted,
			"event batch contains %d events but processor ingress queue capacity is %d; split the batch or increase the processor event queue size",
			len(decoded), i.dispatcher.QueueCapacity(),
		)
	}
	if owner == nil {
		return i.commitBatch(ctx, key, open, batch, decoded)
	}
	var ctrl *eventsv1.EventIngressControl
	err = owner(ctx, func() error {
		var admissionErr error
		ctrl, admissionErr = i.commitBatch(ctx, key, open, batch, decoded)
		return admissionErr
	})
	return ctrl, err
}

// The registration guard, when present, stays held through the local custody
// decision. The stream sends the resulting control after releasing the guard.
func (i *eventIngress) commitBatch(ctx context.Context, key ingressSessionKey, open *eventsv1.EventIngressOpen, batch *eventsv1.ProtocolEventBatch, decoded []events.Event) (*eventsv1.EventIngressControl, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, status.FromContextError(err).Err()
	}
	if i.processingBlocked != nil && i.processingBlocked() {
		return nil, status.Error(codes.Unavailable, "filter policy is faulted")
	}
	if i.closed {
		return nil, status.Error(codes.Unavailable, "event ingress is closed")
	}
	if i.wal.uncertain() {
		return nil, status.Error(codes.FailedPrecondition, errEventWALUncertain.Error())
	}
	if i.lossReceipts != nil && i.lossReceipts.fault != nil {
		return nil, status.Error(codes.FailedPrecondition, "loss receipt state uncertain; restart required before ordinary admission")
	}
	if i.lossReceipts != nil {
		if record, ok := i.lossReceipts.records[lossReceiptIdentity(batch)]; ok {
			payload, digest, encodeErr := eventloss.Encode(batch)
			if encodeErr != nil || !bytes.Equal(record.Payload, payload) || !bytes.Equal(record.Digest, digest[:]) {
				return nil, status.Error(codes.InvalidArgument, "ordinary replay differs from accepted immutable loss carrier")
			}
		}
	}
	state, knownSession := i.sessions[key]
	// Memory-only ingress deliberately loses its admitted high-water marks when
	// the processor restarts. The producer has already deleted cumulatively
	// ACKed batches, so a fresh processor must treat the first retained batch as
	// the new baseline. Otherwise it NACKs an unrecoverable prefix forever and
	// wedges the producer session. Once a session is known, normal gap detection
	// remains strict. Reliable ingress restores its baseline from the WAL.
	if !knownSession && i.wal == nil {
		if batch.BatchSequence > 0 {
			state.batch = batch.BatchSequence - 1
		}
		if batch.FirstEventSequence > 0 {
			state.event = batch.FirstEventSequence - 1
		} else if firstLossSequence := firstReportedLossSequence(batch.GetStats().GetLosses()); firstLossSequence > 0 {
			// A fresh memory-only processor may first see a retained loss-only
			// carrier after earlier batches were ACKed before restart. Treat its
			// first reported sequence as the new baseline, just as a normal batch
			// uses FirstEventSequence above. Coverage within the retained carrier
			// must still be exact from this point onward.
			state.event = firstLossSequence - 1
		}
	}
	if batch.BatchSequence <= state.batch {
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: state.batch, FlowControl: i.currentFlowControl()}, nil
	}
	// A sender can retire a batch after this receiver admitted it but before
	// its ACK reaches the spool. Its immutable replacement must retain that
	// loss coverage for receivers that did not admit the original. Already
	// admitted loss prefixes are therefore harmless; the checks below still
	// require exact coverage for every newly skipped event sequence.
	eventGapFirst := state.event
	if eventGapFirst != ^uint64(0) {
		eventGapFirst++
	}
	hasEventGap := batch.FirstEventSequence > eventGapFirst
	gapLast := uint64(0)
	if hasEventGap {
		gapLast = batch.FirstEventSequence - 1
	} else if batch.FirstEventSequence == 0 {
		// A loss-only replacement may retire older unsent batches. Its exact
		// ranges are the proof that lets the receiver advance across that batch
		// gap without NACKing a sequence the sender has durably retired.
		gapLast = admittedEventHighWater(batch, state.event)
	}
	gapCovered := gapLast >= eventGapFirst && lossRangeCovered(batch.GetStats().GetLosses(), open.SourceNodeId, open.ProducerSessionId, eventGapFirst, gapLast)
	// Coalesced loss-only carriers can also skip batch identities after all
	// of their reported event coverage was already admitted. Such a report
	// explains a retired batch gap without advancing the event high-water.
	retiredCoverage := firstReportedLossSequence(batch.GetStats().GetLosses()) > 0 &&
		firstReportedLossSequence(batch.GetStats().GetLosses()) <= state.event
	if batch.BatchSequence != state.batch+1 && !gapCovered && !(retiredCoverage && !hasEventGap) {
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK, CumulativeAckSequence: state.batch, NackBatchRanges: []*eventsv1.SequenceRange{{First: state.batch + 1, Last: batch.BatchSequence - 1}}, FlowControl: i.currentFlowControl()}, nil
	}
	if batch.FirstEventSequence != 0 && batch.FirstEventSequence <= state.event {
		return nil, status.Error(codes.InvalidArgument, "event sequence overlaps previously admitted events")
	}
	if hasEventGap && !gapCovered {
		return nil, status.Error(codes.InvalidArgument, "event sequence leaves a gap after previously admitted events")
	}
	admittedHighWater := admittedEventHighWater(batch, state.event)
	trailingFirst := eventGapFirst
	if batch.LastEventSequence > 0 {
		if batch.LastEventSequence == ^uint64(0) {
			trailingFirst = 0
		} else {
			trailingFirst = batch.LastEventSequence + 1
		}
	}
	if trailingFirst > 0 && admittedHighWater >= trailingFirst && !lossRangeCovered(batch.GetStats().GetLosses(), open.SourceNodeId, open.ProducerSessionId, trailingFirst, admittedHighWater) {
		return nil, status.Error(codes.InvalidArgument, "event loss coverage leaves a gap before its high-water mark")
	}
	// Loss-only carriers share one immutable receipt identity across the
	// ordinary stream and the independent PAUSE progress RPC.
	if len(batch.Events) == 0 && len(batch.GetStats().GetLosses()) > 0 {
		payload, digest, err := eventloss.Encode(batch)
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, "invalid loss-only carrier")
		}
		if err = i.lossReceipts.admit(batch, payload, digest[:], i.wal); err != nil {
			return nil, status.Error(codes.ResourceExhausted, err.Error())
		}
	}
	if i.wal != nil {
		if err := i.wal.append(batch); err != nil {
			if errors.Is(err, errEventWALUncertain) {
				logger.Error("Event ingress WAL append rollback failed", "error", err)
				return nil, status.Error(codes.FailedPrecondition, errEventWALUncertain.Error())
			}
			return nil, status.Errorf(codes.ResourceExhausted, "recoverable event admission failed: %v", err)
		}
	}
	// Reliable admission is complete once the checksummed record is synced. A
	// retry must not append it again even if the volatile dispatcher is full.
	if i.wal != nil {
		previousBatch := state.batch
		state.batch = batch.BatchSequence
		state.event = admittedEventHighWater(batch, state.event)
		i.sessions[key] = state
		// Once a durable session has an undispatched batch, preserve ordering by
		// leaving subsequent batches in the WAL for recovery as well.
		delivered := i.delivered[key]
		// Validated loss coverage may retire batch identities that were never
		// admitted. Only previously admitted but undispatched batches block
		// dispatch; numeric adjacency would stall after a legitimate gap.
		if delivered.batch == previousBatch && len(i.pending[key]) == 0 && i.enqueueBatch(decoded) {
			i.delivered[key] = state
		} else {
			i.pending[key] = append(i.pending[key], pendingIngressBatch{events: decoded, state: state})
			i.startRetryLocked()
		}
		return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: state.batch, FlowControl: i.currentFlowControl()}, nil
	}
	if !i.dispatcher.EnqueueBatch(decoded) {
		return nil, status.Error(codes.ResourceExhausted, "event ingress queue is full")
	}
	state.batch = batch.BatchSequence
	state.event = admittedEventHighWater(batch, state.event)
	i.sessions[key] = state
	return &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: state.batch, FlowControl: i.currentFlowControl()}, nil
}

// startRetryLocked starts the single bounded retry worker when durable work is
// waiting for dispatcher capacity. The WAL bounds the number and encoded size
// of admitted batches; this queue only retains their already decoded form.
func (i *eventIngress) startRetryLocked() {
	if i.closed || i.retryRunning {
		return
	}
	i.retryRunning = true
	i.retryWG.Add(1)
	go i.retryPending()
}

func (i *eventIngress) retryPending() {
	defer i.retryWG.Done()
	ticker := time.NewTicker(eventIngressRetryInterval)
	defer ticker.Stop()
	for {
		if i.drainPending() {
			return
		}
		select {
		case <-ticker.C:
		case <-i.retryStop:
			i.mu.Lock()
			i.retryRunning = false
			i.mu.Unlock()
			return
		}
	}
}

// drainPending makes one non-blocking pass. A full dispatcher stops a
// session's drain at its head, preserving per-producer order and preventing a
// later batch from being delivered twice or ahead of an earlier batch.
func (i *eventIngress) drainPending() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		i.retryRunning = false
		return true
	}
	remaining := false
	for key, queue := range i.pending {
		for len(queue) > 0 {
			if !i.enqueueBatch(queue[0].events) {
				remaining = true
				break
			}
			i.delivered[key] = queue[0].state
			queue = queue[1:]
		}
		if len(queue) == 0 {
			delete(i.pending, key)
		} else {
			i.pending[key] = queue
		}
	}
	if !remaining && len(i.pending) == 0 {
		i.retryRunning = false
		return true
	}
	return false
}

// stopRetry terminates live retry before shutdown checkpoints and WAL close.
// It is idempotent so construction failures and tests can share cleanup.
func (i *eventIngress) stopRetry() {
	if i == nil {
		return
	}
	i.mu.Lock()
	i.closed = true
	i.mu.Unlock()
	i.stopRetryOnce.Do(func() { close(i.retryStop) })
	i.retryWG.Wait()
}

func firstReportedLossSequence(losses []*eventsv1.EventLoss) uint64 {
	first := uint64(0)
	for _, loss := range losses {
		for _, eventRange := range loss.GetEventSequenceRanges() {
			if eventRange.GetFirst() > 0 && (first == 0 || eventRange.GetFirst() < first) {
				first = eventRange.GetFirst()
			}
		}
	}
	return first
}

func admittedEventHighWater(batch *eventsv1.ProtocolEventBatch, current uint64) uint64 {
	high := max(current, batch.GetLastEventSequence())
	for _, loss := range batch.GetStats().GetLosses() {
		for _, r := range loss.GetEventSequenceRanges() {
			high = max(high, r.GetLast())
		}
	}
	return high
}

func lossRangeCovered(losses []*eventsv1.EventLoss, sourceNodeID, producerSessionID string, first, last uint64) bool {
	if first == 0 || last < first {
		return false
	}
	ranges := make([]*eventsv1.SequenceRange, 0)
	for _, loss := range losses {
		if loss.GetSourceNodeId() != sourceNodeID || loss.GetProducerSessionId() != producerSessionID {
			continue
		}
		for _, r := range loss.GetEventSequenceRanges() {
			ranges = append(ranges, r)
		}
	}
	sort.Slice(ranges, func(a, b int) bool { return ranges[a].GetFirst() < ranges[b].GetFirst() })
	next := first
	for _, r := range ranges {
		if r.GetFirst() > next || r.GetLast() < next {
			continue
		}
		if r.GetLast() >= last {
			return true
		}
		next = r.GetLast() + 1
	}
	return false
}

func ingressEventKind(kind eventsv1.EventKind) (events.Kind, bool) {
	return protoadapter.NativeKind(kind)
}

func (i *eventIngress) currentFlowControl() int32 {
	if i.flowControl == nil {
		return 0
	}
	return i.flowControl()
}

func (i *eventIngress) recover() error {
	if i == nil || i.wal == nil {
		return nil
	}
	checkpoint, err := i.wal.loadCheckpoint()
	if err != nil {
		return err
	}
	i.sessions = checkpoint
	i.delivered = make(map[ingressSessionKey]ingressSession, len(checkpoint))
	for key, state := range checkpoint {
		i.delivered[key] = state
	}
	return i.wal.replay(func(batch *eventsv1.ProtocolEventBatch) error {
		if i.lossReceipts != nil {
			if record, ok := i.lossReceipts.records[lossReceiptIdentity(batch)]; ok {
				payload, digest, err := eventloss.Encode(batch)
				if err != nil || !bytes.Equal(record.Payload, payload) || !bytes.Equal(record.Digest, digest[:]) {
					return errors.New("recovered ordinary carrier conflicts with immutable loss receipt")
				}
			}
		}
		key := ingressKey(batch.SourceNodeId, batch.ProducerSessionId)
		if state := i.sessions[key]; batch.BatchSequence <= state.batch {
			return nil
		}
		decoded, _, err := protoadapter.DecodeBatch(batch)
		if err != nil {
			return fmt.Errorf("decode recovered event batch: %w", err)
		}
		if len(decoded) > i.dispatcher.QueueCapacity() {
			return fmt.Errorf(
				"recover event batch %d for source %q session %q: batch contains %d events but dispatcher queue capacity is %d; increase the processor event queue size to at least %d before restarting",
				batch.BatchSequence, batch.SourceNodeId, batch.ProducerSessionId, len(decoded), i.dispatcher.QueueCapacity(), len(decoded),
			)
		}
		if !i.enqueueBatch(decoded) {
			return errors.New("event queue full during WAL recovery")
		}
		i.mu.Lock()
		state := i.sessions[key]
		if batch.BatchSequence > state.batch {
			state.batch = batch.BatchSequence
			state.event = admittedEventHighWater(batch, state.event)
			i.sessions[key] = state
			i.delivered[key] = state
		}
		i.mu.Unlock()
		return nil
	})
}

type eventWALFile interface {
	io.ReadWriteSeeker
	io.Closer
	Sync() error
	Truncate(int64) error
	Stat() (os.FileInfo, error)
}

type eventWAL struct {
	storageVersion    uint32
	walHeaderSize     int64
	destinationID     string
	receiptBytes      int64
	lossReceipts      *lossReceiptStore
	mu                sync.Mutex
	file              eventWALFile
	rollbackUncertain atomic.Bool // a failed append rollback fences this owner through close
	maxBytes          int64
	// maxRecordBytes mirrors the configured ingress batch limit so every
	// batch accepted before a crash is also valid during recovery.
	maxRecordBytes int
	size           int64
	dir            string
}

func openEventWAL(dir string, max int64) (*eventWAL, error) {
	return openEventWALForDestination(dir, max, "")
}

func openEventWALForDestination(dir string, max int64, destination string) (*eventWAL, error) {
	if err := preflightIngressDestination(dir, destination); err != nil {
		return nil, err
	}
	if max <= 0 {
		max = 1 << 30
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create event ingress WAL directory: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "processor-events.wal"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open event ingress WAL: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	w := &eventWAL{file: f, destinationID: destination, storageVersion: 1, maxBytes: max, maxRecordBytes: defaultIngressMaxBatchBytes, size: info.Size(), dir: dir}
	if destination != "" && info.Size() != 0 {
		w.walHeaderSize = int64(len(boundIngressWALHeader(destination)))
	}
	return w, nil
}

func (w *eventWAL) uncertain() bool {
	return w != nil && w.rollbackUncertain.Load()
}

func (w *eventWAL) checkpoint(sessions map[ingressSessionKey]ingressSession) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.uncertain() {
		return errEventWALUncertain
	}
	durable := durableIngressCheckpoint{Version: w.storageVersion, Sessions: make([]durableIngressSession, 0, len(sessions))}
	if w.destinationID != "" {
		durable.Version = 3
		durable.DestinationID = w.destinationID
		durable.CustodyVersion = w.storageVersion
	}
	for key, state := range sessions {
		durable.Sessions = append(durable.Sessions, durableIngressSession{SourceNodeID: key.sourceNodeID, ProducerSessionID: key.producerSessionID, Batch: state.batch, Event: state.event})
	}
	sort.Slice(durable.Sessions, func(a, b int) bool {
		if durable.Sessions[a].SourceNodeID == durable.Sessions[b].SourceNodeID {
			return durable.Sessions[a].ProducerSessionID < durable.Sessions[b].ProducerSessionID
		}
		return durable.Sessions[a].SourceNodeID < durable.Sessions[b].SourceNodeID
	})
	payload, err := json.Marshal(durable)
	if err != nil {
		return fmt.Errorf("marshal event ingress checkpoint: %w", err)
	}
	tmp, err := os.CreateTemp(w.dir, ".event-ingress-checkpoint-*")
	if err != nil {
		return fmt.Errorf("create event ingress checkpoint: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err = tmp.Write(payload); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write event ingress checkpoint: %w", err)
	}
	if err = os.Rename(tmpName, filepath.Join(w.dir, "processor-events.checkpoint")); err != nil {
		return fmt.Errorf("publish event ingress checkpoint: %w", err)
	}
	return syncIngressDirectory(w.dir)
}

func (w *eventWAL) loadCheckpoint() (map[ingressSessionKey]ingressSession, error) {
	path := filepath.Join(w.dir, "processor-events.checkpoint")
	payload, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[ingressSessionKey]ingressSession), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read event ingress checkpoint: %w", err)
	}
	var durable durableIngressCheckpoint
	if err := json.Unmarshal(payload, &durable); err != nil {
		return nil, fmt.Errorf("decode event ingress checkpoint: %w", err)
	}
	if durable.Version == 0 {
		return loadLegacyIngressCheckpoint(payload)
	}
	if durable.Version == 3 {
		if err := validateBoundIngressCheckpoint(payload); err != nil {
			return nil, err
		}
		if durable.DestinationID == "" || durable.DestinationID != w.destinationID || (durable.CustodyVersion != 1 && durable.CustodyVersion != 2) {
			return nil, errors.New("event ingress WAL destination mismatch or invalid bound checkpoint")
		}
		durable.Version = durable.CustodyVersion
	} else if w.destinationID != "" {
		// Empty legacy checkpoints are upgraded only by bindDestination, before use.
		if len(durable.Sessions) != 0 {
			return nil, errors.New("legacy event ingress WAL has no authenticated destination")
		}
	}
	if durable.Version != 1 && durable.Version != 2 {
		return nil, fmt.Errorf("decode event ingress checkpoint: unsupported version %d", durable.Version)
	}
	w.storageVersion = durable.Version
	result := make(map[ingressSessionKey]ingressSession, len(durable.Sessions))
	for _, state := range durable.Sessions {
		key := ingressKey(state.SourceNodeID, state.ProducerSessionID)
		if key.sourceNodeID == "" || key.producerSessionID == "" {
			return nil, errors.New("decode event ingress checkpoint: session identity is required")
		}
		if _, exists := result[key]; exists {
			return nil, errors.New("decode event ingress checkpoint: duplicate session identity")
		}
		result[key] = ingressSession{batch: state.Batch, event: state.Event}
	}
	return result, nil
}

func loadLegacyIngressCheckpoint(payload []byte) (map[ingressSessionKey]ingressSession, error) {
	legacy := make(map[string]durableIngressSession)
	if err := json.Unmarshal(payload, &legacy); err != nil {
		return nil, fmt.Errorf("decode legacy event ingress checkpoint: %w", err)
	}
	result := make(map[ingressSessionKey]ingressSession, len(legacy))
	for encoded, state := range legacy {
		parts := strings.SplitN(encoded, "\x00", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return nil, errors.New("decode legacy event ingress checkpoint: invalid session identity")
		}
		result[ingressKey(parts[0], parts[1])] = ingressSession{batch: state.Batch, event: state.Event}
	}
	return result, nil
}

type durableIngressCheckpoint struct {
	DestinationID  string                  `json:"destination_id,omitempty"`
	CustodyVersion uint32                  `json:"custody_version,omitempty"`
	Version        uint32                  `json:"version"`
	Sessions       []durableIngressSession `json:"sessions"`
}

type durableIngressSession struct {
	SourceNodeID      string `json:"source_node_id"`
	ProducerSessionID string `json:"producer_session_id"`
	Batch             uint64 `json:"batch"`
	Event             uint64 `json:"event"`
}

func syncIngressDirectory(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (w *eventWAL) append(batch *eventsv1.ProtocolEventBatch) error {
	payload, err := proto.Marshal(batch)
	if err != nil {
		return err
	}
	recordSize := int64(8 + len(payload))
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.uncertain() {
		return errEventWALUncertain
	}
	if recordSize > w.maxBytes-w.receiptBytes-w.size {
		return fmt.Errorf("WAL byte limit exceeded")
	}
	var header [8]byte
	binary.BigEndian.PutUint32(header[:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(header[4:], crc32.ChecksumIEEE(payload))
	if _, err = w.file.Write(header[:]); err == nil {
		_, err = w.file.Write(payload)
	}
	if err == nil {
		err = w.file.Sync()
	}
	if err != nil {
		if rollbackErr := w.rollbackAppend(); rollbackErr != nil {
			w.rollbackUncertain.Store(true)
			return errors.Join(errEventWALUncertain, err, rollbackErr)
		}
		return err
	}
	w.size += recordSize
	return nil
}

func (w *eventWAL) rollbackAppend() error {
	if err := w.file.Truncate(w.size); err != nil {
		return fmt.Errorf("truncate failed WAL append: %w", err)
	}
	if _, err := w.file.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek after failed WAL append: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync failed WAL rollback: %w", err)
	}
	return nil
}

func (w *eventWAL) replay(fn func(*eventsv1.ProtocolEventBatch) error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.uncertain() {
		return errEventWALUncertain
	}
	// A previous owner may have left a complete record after an uncertain sync.
	// Establish durability before replay publishes any recovered work.
	if w.size > w.walHeaderSize {
		if err := w.file.Sync(); err != nil {
			return fmt.Errorf("sync recovered event ingress WAL: %w", err)
		}
	}
	if _, err := w.file.Seek(w.walHeaderSize, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReader(w.file)
	validSize := w.walHeaderSize
	for {
		var h [8]byte
		_, err := io.ReadFull(r, h[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			if err = w.truncateTornTail(validSize); err != nil {
				return err
			}
			break
		}
		if err != nil {
			return fmt.Errorf("read WAL header: %w", err)
		}
		n := binary.BigEndian.Uint32(h[:4])
		if n == 0 || uint64(n) > uint64(w.maxRecordBytes) {
			return errors.New("invalid WAL record length")
		}
		b := make([]byte, n)
		if _, err = io.ReadFull(r, b); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				if err = w.truncateTornTail(validSize); err != nil {
					return err
				}
				break
			}
			return err
		}
		if crc32.ChecksumIEEE(b) != binary.BigEndian.Uint32(h[4:]) {
			return errors.New("event ingress WAL checksum mismatch")
		}
		batch := new(eventsv1.ProtocolEventBatch)
		if err = proto.Unmarshal(b, batch); err != nil {
			return err
		}
		if err = fn(batch); err != nil {
			return err
		}
		validSize += int64(len(h) + len(b))
	}
	_, err := w.file.Seek(0, io.SeekEnd)
	return err
}

func (w *eventWAL) truncateTornTail(validSize int64) error {
	if err := w.file.Truncate(validSize); err != nil {
		return fmt.Errorf("truncate torn event ingress WAL tail: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync truncated event ingress WAL: %w", err)
	}
	w.size = validSize
	return nil
}
func (w *eventWAL) close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return errors.Join(w.file.Close(), w.lossReceipts.close())
}

func (w *eventWAL) reset() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.uncertain() {
		return errEventWALUncertain
	}
	if err := w.file.Truncate(w.walHeaderSize); err != nil {
		return err
	}
	// A previous owner may have left a complete record after an uncertain sync.
	// Establish durability before replay publishes any recovered work.
	if w.size > w.walHeaderSize {
		if err := w.file.Sync(); err != nil {
			return fmt.Errorf("sync recovered event ingress WAL: %w", err)
		}
	}
	if _, err := w.file.Seek(w.walHeaderSize, io.SeekStart); err != nil {
		return err
	}
	if err := w.file.Sync(); err != nil {
		return err
	}
	w.size = w.walHeaderSize
	return nil
}

// requireSparseStorageVersion preserves the last durable dispatch checkpoint;
// recording a sparse report never checkpoints newer pending application work.
func (w *eventWAL) requireSparseStorageVersion() error {
	if w.storageVersion == 2 {
		return nil
	}
	checkpoint, err := w.loadCheckpoint()
	if err != nil {
		return err
	}
	w.storageVersion = 2
	if err = w.checkpoint(checkpoint); err != nil {
		return fmt.Errorf("upgrade sparse ingress storage: %w", err)
	}
	return nil
}
