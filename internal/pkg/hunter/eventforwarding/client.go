// Package eventforwarding implements the hunter side of normalized event ingestion.
package eventforwarding

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"google.golang.org/grpc/metadata"
)

type Stream interface {
	Send(*eventsv1.EventIngressMessage) error
	Recv() (*eventsv1.EventIngressControl, error)
}

// LossReporter independently admits an immutable loss-only carrier. Its result
// must never be interpreted as an acknowledgement of ordinary event custody.
type LossReporter func(context.Context, *eventsv1.ProtocolEventBatch) error

// DestinationAccessGate owns destination-wide access independently of producer
// sessions. The callback serializes final payload admission with block commits;
// its owner must outlive every client that references it.
type DestinationAccessGate interface {
	DestinationBinding() eventdest.Binding
	WithPayloadAdmission(func() error) error
	WithCustodyMutation(func() error) error
	Status() eventspool.Status
	DestinationAccessChanges() <-chan struct{}
}

type Config struct {
	// SendAllowed is an optional local shutdown admission fence. It grants no authority.
	SendAllowed             func() bool
	Destination             eventdest.Binding
	SharedDestinationAccess DestinationAccessGate
	SourceNodeID            string
	ProducerSessionID       string
	EventAPIMajor           uint32
	SemanticProfileRevision uint32
	EventKinds              []eventsv1.EventKind
	Profile                 eventsv1.IngressProfile
	SlowInterval            time.Duration
	Clock                   pacing.Clock
	// OnLoss runs synchronously in observation order. It may read this client's
	// LossMetadataSnapshot; it must not reenter mutating sink operations.
	OnLoss      func(eventsv1.LossKind, uint64)
	RelayNodeID string
}

// Client persists before sending and deletes only after a cumulative ACK.
// Re-running Serve with a replacement stream retransmits every unacknowledged
// batch with its original identity for processor-side deduplication.
type Client struct {
	config         Config
	kindsMu        sync.RWMutex
	acceptedKinds  []eventsv1.EventKind
	negotiated     bool
	spool          *eventspool.Spool
	wake           chan struct{}
	pacer          *pacing.Limiter
	flowControl    atomic.Int32
	delivery       deliveryCounters
	diagnosticMu   sync.RWMutex
	diagnosticSink *Sink

	batchFetches atomic.Uint64
	// controlReceived is a deterministic test seam invoked after a received
	// control is queued for Serve. Production clients leave it nil.
	controlReceived func()
	// controlReceiverExited is a deterministic test seam invoked when a
	// per-Serve control receiver exits. Production clients leave it nil.
	controlReceiverExited func()
}

const batchFetchLimit = 128

const blockedRetentionInterval = 100 * time.Millisecond

func (c *Client) ProducerSessionID() string { return c.config.ProducerSessionID }

// SessionPolicySnapshot returns the store's current policy only while it still
// belongs to this client's fixed producer. Owners must use the returned policy
// in an atomic storage comparison before changing destination access.
func (c *Client) SessionPolicySnapshot() (eventspool.SessionPolicy, bool) {
	policy, ok := c.spool.SessionPolicy()
	if !ok || policy.SourceNodeID != c.config.SourceNodeID || policy.ProducerSessionID != c.config.ProducerSessionID {
		return eventspool.SessionPolicy{}, false
	}
	return policy, true
}

func (c *Client) Destination() eventdest.Binding { return c.config.Destination }

func (c *Client) IngressProfile() eventsv1.IngressProfile { return c.config.Profile }

// HasPending reports whether the durable spool contains unacknowledged event
// batches or loss coverage awaiting a bounded loss-only batch. A forwarding-
// mode fallback must not strand either form of durable state.
func (c *Client) HasPending() bool { return c.spool.HasPending() }

func New(config Config, spool *eventspool.Spool) (*Client, error) {
	if spool == nil {
		return nil, errors.New("new event forwarding client: spool is required")
	}
	if config.SourceNodeID == "" || config.ProducerSessionID == "" {
		return nil, errors.New("new event forwarding client: source node and producer session are required")
	}
	if config.SharedDestinationAccess != nil && config.SharedDestinationAccess.DestinationBinding() != config.Destination {
		return nil, errors.New("shared event destination owner does not match forwarding binding")
	}
	if config.Destination != (eventdest.Binding{}) {
		if err := config.Destination.Validate(); err != nil {
			return nil, err
		}
		policy, ok := spool.SessionPolicy()
		if !ok || policy.Version != 2 || policy.SourceNodeID != config.SourceNodeID || policy.ProducerSessionID != config.ProducerSessionID || policy.DestinationID != config.Destination.DestinationID || policy.AuthoritySPKIFingerprint != config.Destination.AuthoritySPKIFingerprint {
			return nil, errors.New("event forwarding destination does not match bound spool session")
		}
	} else if policy, ok := spool.SessionPolicy(); ok && policy.Version == 2 {
		return nil, errors.New("bound event spool requires authenticated destination forwarding")
	}
	if config.EventAPIMajor == 0 {
		config.EventAPIMajor = 1
	}
	if config.Profile == eventsv1.IngressProfile_INGRESS_PROFILE_UNSPECIFIED {
		config.Profile = eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
	}
	if config.SlowInterval <= 0 {
		config.SlowInterval = 100 * time.Millisecond
	}
	if config.Clock == nil {
		config.Clock = pacing.RealClock{}
	}
	return &Client{delivery: newDeliveryCounters(), config: config, spool: spool, wake: make(chan struct{}, 1), pacer: pacing.New(config.Clock, config.SlowInterval)}, nil
}

// SetAcceptedKinds applies registration negotiation without rewriting durable
// batches. A downgrade incompatible with pending data is rejected explicitly;
// existing delivery identities and acknowledgement boundaries remain intact.
func (c *Client) SetAcceptedKinds(kinds []eventsv1.EventKind) error {
	c.kindsMu.Lock()
	defer c.kindsMu.Unlock()
	same := c.negotiated && len(kinds) == len(c.acceptedKinds)
	if same {
		for i, k := range kinds {
			if k != c.acceptedKinds[i] {
				same = false
				break
			}
		}
	}
	if same {
		return nil
	}
	if err := c.validateAcceptedKindsLocked(kinds); err != nil {
		return err
	}
	c.acceptedKinds = append([]eventsv1.EventKind(nil), kinds...)
	c.negotiated = true
	return nil
}

// ValidateAcceptedKinds checks a candidate against durable pending data without
// publishing its tentative profile to a running producer.
func (c *Client) ValidateAcceptedKinds(kinds []eventsv1.EventKind) error {
	c.kindsMu.RLock()
	defer c.kindsMu.RUnlock()
	return c.validateAcceptedKindsLocked(kinds)
}

func (c *Client) validateAcceptedKindsLocked(kinds []eventsv1.EventKind) error {
	supported := func(kind eventsv1.EventKind) bool {
		for _, k := range kinds {
			if k == kind {
				return true
			}
		}
		return false
	}
	var after uint64
	for {
		batches, err := c.spool.BatchesAfter(c.config.SourceNodeID, c.config.ProducerSessionID, after, batchFetchLimit)
		if err != nil {
			return fmt.Errorf("check negotiated event kinds: %w", err)
		}
		for _, batch := range batches {
			for _, event := range batch.Events {
				native, omission, err := protoadapter.FromProto(event)
				if err != nil {
					return fmt.Errorf("decode unacknowledged event: %w", err)
				}
				if omission != nil || native == nil {
					return errors.New("unacknowledged event kind is unknown")
				}
				kind, ok := protoadapter.WireKind(native.Kind())
				if !ok || !supported(kind) {
					return fmt.Errorf("unacknowledged event kind %s is unsupported by negotiated peer", kind)
				}
			}
			after = batch.BatchSequence
		}
		if len(batches) < batchFetchLimit {
			break
		}
	}
	return nil
}

func (c *Client) eventKindsLocked() []eventsv1.EventKind {
	if c.negotiated {
		return c.acceptedKinds
	}
	return c.config.EventKinds
}

func (c *Client) supportsKindLocked(kind eventsv1.EventKind) bool {
	kinds := c.eventKindsLocked()
	if len(kinds) == 0 && !c.negotiated {
		return true
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func (c *Client) Enqueue(batch *eventsv1.ProtocolEventBatch) (eventspool.EnqueueResult, error) {
	return c.enqueueWithReporter(batch, c.reportLoss)
}

func (c *Client) enqueueWithReporter(batch *eventsv1.ProtocolEventBatch, report func(eventsv1.LossKind, uint64)) (eventspool.EnqueueResult, error) {
	if batch == nil {
		return eventspool.EnqueueResult{}, errors.New("enqueue forwarded event batch: nil batch")
	}
	if batch.GetSourceNodeId() != c.config.SourceNodeID || batch.GetProducerSessionId() != c.config.ProducerSessionID {
		return eventspool.EnqueueResult{}, errors.New("enqueue forwarded event batch: producer identity does not match fixed session")
	}
	var result eventspool.EnqueueResult
	var err error
	if c.config.SharedDestinationAccess != nil && len(batch.GetEvents()) > 0 {
		err = c.config.SharedDestinationAccess.WithPayloadAdmission(func() error {
			var enqueueErr error
			result, enqueueErr = c.spool.Enqueue(batch)
			return enqueueErr
		})
	} else {
		err = c.withCustodyMutation(func() error {
			var enqueueErr error
			result, enqueueErr = c.spool.Enqueue(batch)
			return enqueueErr
		})
	}
	c.afterEnqueueWithReporter(result, err, report)
	return result, err
}

func (c *Client) flushPendingLosses(batchSequence uint64, semanticProfileRevision uint32) (eventspool.EnqueueResult, error) {
	return c.flushPendingLossesWithReporter(batchSequence, semanticProfileRevision, c.reportLoss)
}

func (c *Client) flushPendingLossesWithReporter(batchSequence uint64, semanticProfileRevision uint32, report func(eventsv1.LossKind, uint64)) (eventspool.EnqueueResult, error) {
	var result eventspool.EnqueueResult
	err := c.withCustodyMutation(func() error {
		var flushErr error
		result, flushErr = c.spool.FlushPendingLosses(c.config.SourceNodeID, c.config.ProducerSessionID, batchSequence, semanticProfileRevision)
		return flushErr
	})
	c.afterEnqueueWithReporter(result, err, report)
	return result, err
}

// FlushPendingLosses publishes one bounded durable loss carrier and wakes an
// active forwarding stream when the carrier commits. Terminal-sequence
// recovery uses this after older records drain enough capacity from the spool.
func (c *Client) FlushPendingLosses(batchSequence uint64, semanticProfileRevision uint32) (eventspool.EnqueueResult, error) {
	return c.flushPendingLosses(batchSequence, semanticProfileRevision)
}

func (c *Client) retainLosses(losses []*eventsv1.EventLoss) (eventspool.RetentionResult, error) {
	var result eventspool.RetentionResult
	err := c.withCustodyMutation(func() error {
		var retainErr error
		result, retainErr = c.spool.RetainLosses(losses)
		return retainErr
	})
	if result.Committed {
		logCommittedCleanup(err)
	}
	return result, err
}

func (c *Client) withCustodyMutation(mutate func() error) error {
	if c.config.SharedDestinationAccess != nil {
		return c.config.SharedDestinationAccess.WithCustodyMutation(mutate)
	}
	return mutate()
}

func (c *Client) pendingLossesRequireFlush(batchSequence uint64, semanticProfileRevision uint32) (bool, error) {
	return c.spool.PendingLossesRequireFlush(c.config.SourceNodeID, c.config.ProducerSessionID, batchSequence, semanticProfileRevision)
}

func (c *Client) afterEnqueueWithReporter(result eventspool.EnqueueResult, err error, report func(eventsv1.LossKind, uint64)) {
	if (result.Stored || result.Rejection != eventspool.RejectionNone || err == nil || errors.Is(err, eventspool.ErrRecordTooLarge)) && report != nil {
		for _, loss := range result.Losses {
			if loss != nil {
				report(loss.GetKind(), loss.GetCount())
			}
		}
	}
	if result.Stored {
		c.notify()
	}
	if result.Stored {
		logCommittedCleanup(err)
	}
}

func logCommittedCleanup(err error) {
	var cleanupErr *eventspool.CleanupError
	if errors.As(err, &cleanupErr) {
		logger.Warn("Event spool cleanup deferred after committed enqueue",
			"operation", cleanupErr.Operation,
			"path", cleanupErr.Path,
			"error", cleanupErr.Err,
			"logical_commit", true,
		)
	}
}

// Serve runs one stream attempt. cancelStream must cancel the context used to
// create stream; Serve calls it on every return path so a concurrent Recv is
// released before the caller reconnects with a replacement stream.
func (c *Client) Serve(ctx context.Context, stream Stream, cancelStream context.CancelFunc) error {
	return c.serve(ctx, stream, cancelStream, nil, nil, nil)
}

// ServeNegotiated opens a candidate with a tentative kind profile. The accepted
// callback runs after peer acceptance and profile validation, before replay. It
// must commit SetAcceptedKinds only after the owner has completed setup; a failed
// setup can return without changing the producer's accepted profile.
func (c *Client) ServeNegotiated(ctx context.Context, stream Stream, cancelStream context.CancelFunc, kinds []eventsv1.EventKind, accepted func() error) error {
	return c.ServeNegotiatedWithLossReporter(ctx, stream, cancelStream, kinds, accepted, nil)
}

// ServeNegotiatedWithLossReporter enables independently negotiated loss progress
// without changing the ordered stream or its cumulative acknowledgement history.
// A nil reporter retains the legacy PAUSE behavior explicitly.
func (c *Client) ServeNegotiatedWithLossReporter(ctx context.Context, stream Stream, cancelStream context.CancelFunc, kinds []eventsv1.EventKind, accepted func() error, reporter LossReporter) error {
	if cancelStream == nil {
		return errors.New("serve event forwarding: stream cancel is required")
	}
	if accepted == nil {
		cancelStream()
		return errors.New("serve negotiated event forwarding: acceptance callback is required")
	}
	if err := c.ValidateAcceptedKinds(kinds); err != nil {
		cancelStream()
		return err
	}
	return c.serve(ctx, stream, cancelStream, kinds, accepted, reporter)
}

func (c *Client) serve(ctx context.Context, stream Stream, cancelStream context.CancelFunc, candidateKinds []eventsv1.EventKind, acceptedCallback func() error, reporter LossReporter) (retErr error) {
	if cancelStream == nil {
		return errors.New("serve event forwarding: stream cancel is required")
	}
	var cancelOnce sync.Once
	cancelRPC := func() { cancelOnce.Do(cancelStream) }
	var receiverDone chan struct{}
	var cancelControls context.CancelFunc
	var terminalReceiveErr error // Published before receiverDone closes.
	preserveReceiveRejection := false
	defer func() {
		cancelRPC()
		if cancelControls != nil {
			cancelControls()
		}
		if receiverDone != nil {
			<-receiverDone
		}
		// A failed Send may expose only EOF while Recv holds the RPC status.
		// Preserve proof actually observed on this verified stream; unrelated
		// callback or independent-RPC failures cannot borrow that proof.
		if preserveReceiveRejection {
			if _, trusted := AuthenticatedRejectionReason(terminalReceiveErr); trusted {
				retErr = errors.Join(retErr, terminalReceiveErr)
			}
		}
	}()
	if stream == nil {
		return errors.New("serve event forwarding: stream is required")
	}
	originalStream := stream
	if c.config.Destination != (eventdest.Binding{}) {
		authenticated, ok := stream.(interface {
			Header() (metadata.MD, error)
			Context() context.Context
		})
		if !ok {
			return errors.New("serve event forwarding: destination authentication unavailable")
		}
		headers, err := authenticated.Header()
		if err != nil {
			return fmt.Errorf("serve event forwarding: receive destination binding: %w", err)
		}
		if err := eventdest.VerifyResponse(authenticated.Context(), headers, c.config.Destination); err != nil {
			return fmt.Errorf("serve event forwarding: authenticate destination: %w", err)
		}
		stream = authenticatedRejectionStream{Stream: stream}
	}
	c.kindsMu.RLock()
	kinds := append([]eventsv1.EventKind(nil), c.eventKindsLocked()...)
	c.kindsMu.RUnlock()
	if candidateKinds != nil {
		kinds = append([]eventsv1.EventKind(nil), candidateKinds...)
	}
	open := &eventsv1.EventIngressOpen{SourceNodeId: c.config.SourceNodeID, ProducerSessionId: c.config.ProducerSessionID, EventApiMajor: c.config.EventAPIMajor, SemanticProfileRevision: c.config.SemanticProfileRevision, EventKinds: kinds, Profile: c.config.Profile, RelayNodeId: c.config.RelayNodeID}
	if c.config.SendAllowed != nil && !c.config.SendAllowed() {
		return context.Canceled
	}
	if err := stream.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Open{Open: open}}); err != nil {
		if errors.Is(err, io.EOF) {
			if _, verified := stream.(authenticatedRejectionStream); verified {
				// No receive owner exists yet. Cancel before draining buffered
				// controls so shutdown never requires another remote response.
				cancelRPC()
				terminalReceiveErr = receiveTerminalStatus(stream)
				preserveReceiveRejection = true
			}
		}
		return fmt.Errorf("serve event forwarding: send open: %w", err)
	}
	accepted, err := stream.Recv()
	if err != nil {
		return fmt.Errorf("serve event forwarding: receive acceptance: %w", err)
	}
	if err := validateControl(accepted, true); err != nil {
		return err
	}
	if accepted.GetKind() != eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED {
		return fmt.Errorf("serve event forwarding: profile rejected: %s", accepted.GetError())
	}
	if accepted.GetAcceptedProfile() != c.config.Profile {
		return fmt.Errorf("serve event forwarding: processor accepted profile %s, requested %s", accepted.GetAcceptedProfile(), c.config.Profile)
	}

	if err := eventregistration.VerifyAcceptance(ctx, originalStream); err != nil {
		return err
	}

	if acceptedCallback != nil {
		if err := acceptedCallback(); err != nil {
			return fmt.Errorf("serve event forwarding: commit candidate: %w", err)
		}
	}

	serveCtx, cancelServe := context.WithCancel(ctx)
	cancelControls = cancelServe
	controls := make(chan controlResult, 1)
	receiverDone = make(chan struct{})
	go func() {
		defer close(receiverDone)
		terminalReceiveErr = receiveControls(serveCtx, stream, controls, c.controlReceived, c.controlReceiverExited)
	}()
	// The initial retrieval observes everything committed before Serve starts;
	// discard the coalesced historical wake so an empty suffix does not cause a
	// redundant fetch. A concurrent enqueue is still visible in that retrieval.
	select {
	case <-c.wake:
	default:
	}
	highestSent := uint64(0)
	c.flowControl.Store(accepted.GetFlowControl())
	paused := accepted.GetFlowControl() == int32(data.FlowControl_FLOW_PAUSE)
	var cached []*eventsv1.ProtocolEventBatch
	needFetch := true
	lossCtx, cancelLoss := context.WithCancel(eventregistration.WithGeneration(ctx, nil))
	var lossResult <-chan error
	var lossJoined <-chan struct{}
	defer func() {
		cancelLoss()
		if lossJoined != nil {
			<-lossJoined
		}
	}()
	var lossCached []*eventsv1.ProtocolEventBatch
	var lossScanAfter uint64
	needLossFetch := true
	finishLoss := func(err error) error {
		<-lossJoined
		lossResult, lossJoined = nil, nil
		if err != nil {
			return fmt.Errorf("serve event forwarding: independent loss report: %w", err)
		}
		return nil
	}
serveLoop:
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Give ACK/NACK and flow-control messages priority between batches. This
		// bounds overshoot to one batch when the processor asks us to pause.
		select {
		case err := <-lossResult:
			if err := finishLoss(err); err != nil {
				return err
			}
			continue
		case result := <-controls:
			var handleErr error
			var rewind bool
			paused, highestSent, rewind, handleErr = c.handleControl(ctx, result, paused, highestSent)
			if handleErr != nil {
				return handleErr
			}
			if rewind {
				cached = nil
				needFetch = true
			}
			continue
		default:
		}
		// Subscribe before reading state so a concurrent access decision cannot
		// strand an idle sender or be lost between observation and parking.
		accessChanged := c.spool.DestinationAccessChanges()
		var sharedAccessChanged <-chan struct{}
		if c.config.SharedDestinationAccess != nil {
			sharedAccessChanged = c.config.SharedDestinationAccess.DestinationAccessChanges()
		}
		blocked, err := c.destinationBlocked()
		if err != nil {
			return fmt.Errorf("serve event forwarding: destination owner: %w", err)
		}
		if blocked {
			if err := c.withCustodyMutation(func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return c.spool.MaintainRetentionForSession(c.config.SourceNodeID, c.config.ProducerSessionID)
			}); err != nil {
				if nonCleanupError(err) != nil {
					return fmt.Errorf("serve event forwarding: blocked retention: %w", err)
				}
				logCommittedCleanup(err)
			}
		}
		var pacingTimer pacing.Timer
		var pacingReady <-chan time.Time
		if (paused || blocked) && reporter != nil && lossResult == nil {
			if len(lossCached) == 0 && needLossFetch {
				var err error
				lossCached, lossScanAfter, err = c.spool.LossBatchesAfter(c.config.SourceNodeID, c.config.ProducerSessionID, lossScanAfter, batchFetchLimit)
				if err != nil {
					return fmt.Errorf("serve event forwarding: retrieve independent loss carriers: %w", err)
				}
				needLossFetch = len(lossCached) == batchFetchLimit
			}
			if len(lossCached) > 0 {
				next := lossCached[0]
				lossCached[0] = nil
				lossCached = lossCached[1:]
				result := make(chan error, 1)
				joined := make(chan struct{})
				lossResult, lossJoined = result, joined
				go func() {
					defer close(joined)
					var retained bool
					err := c.withCustodyMutation(func() error {
						if err := lossCtx.Err(); err != nil {
							return err
						}
						var offerErr error
						retained, offerErr = c.spool.MarkLossOffered(next)
						return offerErr
					})
					if err == nil && retained {
						if c.config.SendAllowed != nil && !c.config.SendAllowed() {
							err = context.Canceled
						} else {
							c.delivery.recordLossReport(false)
							err = reporter(lossCtx, next)
							if err == nil {
								c.delivery.recordLossReport(true)
							}
						}
					}
					result <- err
				}()
			} else if needLossFetch {
				continue serveLoop
			}
		}
		if !paused && !blocked {
			if len(cached) == 0 && needFetch {
				var err error
				cached, err = c.spool.BatchesAfter(c.config.SourceNodeID, c.config.ProducerSessionID, highestSent, batchFetchLimit)
				c.batchFetches.Add(1)
				if err != nil {
					return fmt.Errorf("serve event forwarding: retrieve batches after %d: %w", highestSent, err)
				}
				needFetch = len(cached) == batchFetchLimit
			}
			for len(cached) > 0 {
				next := cached[0]
				sequence := next.GetBatchSequence()
				if sequence <= highestSent || !c.spool.Contains(c.config.SourceNodeID, c.config.ProducerSessionID, sequence) {
					cached[0] = nil
					cached = cached[1:]
					continue
				}
				if len(next.Events) > 0 && c.flowControl.Load() == int32(data.FlowControl_FLOW_SLOW) {
					if remaining := c.pacer.Remaining(); remaining > 0 {
						pacingTimer = c.config.Clock.NewTimer(remaining)
						pacingReady = pacingTimer.Chan()
						break
					}
				}
				markOffered := func() error {
					if err := ctx.Err(); err != nil {
						return err
					}
					return c.spool.MarkOffered(c.config.SourceNodeID, c.config.ProducerSessionID, sequence)
				}
				var offerErr error
				if c.config.SharedDestinationAccess != nil {
					offerErr = c.config.SharedDestinationAccess.WithPayloadAdmission(markOffered)
				} else {
					offerErr = markOffered()
				}
				if err := offerErr; err != nil {
					if errors.Is(err, eventspool.ErrDestinationBlocked) {
						continue serveLoop
					}
					return fmt.Errorf("serve event forwarding: record offer %d: %w", sequence, err)
				}
				cached[0] = nil
				cached = cached[1:]
				if len(next.Events) > 0 {
					c.pacer.Admit()
				}
				if c.config.SendAllowed != nil && !c.config.SendAllowed() {
					return context.Canceled
				}
				c.delivery.recordAttempt(next.BatchSequence, uint64(len(next.Events)))
				if err := stream.Send(&eventsv1.EventIngressMessage{Message: &eventsv1.EventIngressMessage_Batch{Batch: next}}); err != nil {
					preserveReceiveRejection = errors.Is(err, io.EOF)
					if ctxErr := ctx.Err(); preserveReceiveRejection && ctxErr != nil {
						// gRPC can return EOF from Send when the caller cancels the stream.
						return ctxErr
					}
					return fmt.Errorf("serve event forwarding: send batch %d: %w", sequence, err)
				}
				highestSent = sequence
				continue serveLoop
			}
			// Removal may consume the entire cached suffix without sending a
			// batch. Fetch the next window before waiting: the enqueue wake may
			// already have been consumed while paused, and older ACK retirement
			// does not produce a wake at all.
			if needFetch && len(cached) == 0 {
				continue serveLoop
			}
		}

		var retentionTimer *time.Timer
		var retentionReady <-chan time.Time
		if blocked {
			retentionTimer = time.NewTimer(blockedRetentionInterval)
			retentionReady = retentionTimer.C
		}
		// Timers are stopped before control processing, including its error paths.
		stopRetention := func() {
			if retentionTimer != nil {
				retentionTimer.Stop()
			}
		}
		select {
		case <-ctx.Done():
			stopRetention()
			if pacingTimer != nil {
				pacingTimer.Stop()
			}
			return ctx.Err()
		case <-accessChanged:
			stopRetention()
			needLossFetch = true
		case <-sharedAccessChanged:
			stopRetention()
			needLossFetch = true
		case <-retentionReady:
			needLossFetch = true
		case <-pacingReady:
			stopRetention()
		case <-c.wake:
			stopRetention()
			needFetch = true
			needLossFetch = true
		case err := <-lossResult:
			stopRetention()
			if err := finishLoss(err); err != nil {
				if pacingTimer != nil {
					pacingTimer.Stop()
				}
				return err
			}
		case result := <-controls:
			stopRetention()
			var handleErr error
			var rewind bool
			paused, highestSent, rewind, handleErr = c.handleControl(ctx, result, paused, highestSent)
			if handleErr != nil {
				if pacingTimer != nil {
					pacingTimer.Stop()
				}
				return handleErr
			}
			if rewind {
				cached = nil
				needFetch = true
			}
		}
		if pacingTimer != nil {
			pacingTimer.Stop()
		}
	}
}

func (c *Client) destinationBlocked() (bool, error) {
	blocked := false
	check := func(status eventspool.Status) error {
		if status.Closed {
			return eventspool.ErrClosed
		}
		if status.DurabilityUncertain {
			return eventspool.ErrDurabilityUncertain
		}
		if status.CheckpointRequired {
			return eventspool.ErrCheckpointRequired
		}
		blocked = blocked || status.DestinationAccess.Mode == destinationaccess.Blocked || status.DestinationAccessPending
		return nil
	}
	if err := check(c.spool.Status()); err != nil {
		return false, err
	}
	if c.config.SharedDestinationAccess != nil {
		if err := check(c.config.SharedDestinationAccess.Status()); err != nil {
			return false, err
		}
	}
	return blocked, nil
}

func (c *Client) handleControl(ctx context.Context, result controlResult, paused bool, highestSent uint64) (bool, uint64, bool, error) {
	if result.err != nil {
		if errors.Is(result.err, io.EOF) && ctx.Err() != nil {
			return paused, highestSent, false, ctx.Err()
		}
		return paused, highestSent, false, fmt.Errorf("serve event forwarding: receive control: %w", result.err)
	}
	ctrl := result.control
	if err := validateControl(ctrl, false); err != nil {
		return paused, highestSent, false, err
	}
	frontier, err := c.spool.OfferedThrough(c.config.SourceNodeID, c.config.ProducerSessionID)
	if err != nil {
		return paused, highestSent, false, err
	}
	if ctrl.GetCumulativeAckSequence() > frontier {
		return paused, highestSent, false, errors.New("serve event forwarding: ACK exceeds durable offered history")
	}
	for _, r := range ctrl.GetNackBatchRanges() {
		if r == nil || len(r.ProtoReflect().GetUnknown()) != 0 || r.GetFirst() == 0 || r.GetLast() < r.GetFirst() || r.GetLast() > frontier {
			return paused, highestSent, false, errors.New("serve event forwarding: invalid NACK batch ranges")
		}
	}
	switch ctrl.GetKind() {
	case eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK:
		if err := c.withCustodyMutation(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return c.acknowledge(ctrl.GetCumulativeAckSequence())
		}); err != nil {
			return paused, highestSent, false, err
		}
	case eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK:
		rewind := false
		for _, r := range ctrl.GetNackBatchRanges() {
			if r.GetFirst() <= highestSent {
				highestSent = r.GetFirst() - 1
				rewind = true
			}
		}
		c.flowControl.Store(ctrl.GetFlowControl())
		return ctrl.GetFlowControl() == int32(data.FlowControl_FLOW_PAUSE), highestSent, rewind, nil
	case eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW:
		// All valid controls carry flow state, including ACKs and NACKs.
	}
	c.flowControl.Store(ctrl.GetFlowControl())
	return ctrl.GetFlowControl() == int32(data.FlowControl_FLOW_PAUSE), highestSent, false, nil
}

// All scalar fields in this wire API use proto3 defaults. Kind determines which
// fields may carry values; flow zero is explicitly CONTINUE on every control.
func validateControl(ctrl *eventsv1.EventIngressControl, initial bool) error {
	if ctrl == nil || len(ctrl.ProtoReflect().GetUnknown()) != 0 || ctrl.GetError() != "" {
		return errors.New("serve event forwarding: malformed control or processor error")
	}
	if ctrl.GetFlowControl() < int32(data.FlowControl_FLOW_CONTINUE) || ctrl.GetFlowControl() > int32(data.FlowControl_FLOW_RESUME) {
		return errors.New("serve event forwarding: invalid flow control")
	}
	if initial {
		if ctrl.Kind != eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED || ctrl.CumulativeAckSequence != 0 || len(ctrl.NackBatchRanges) != 0 {
			return errors.New("serve event forwarding: invalid acceptance control")
		}
		return nil
	}
	if ctrl.AcceptedProfile != eventsv1.IngressProfile_INGRESS_PROFILE_UNSPECIFIED {
		return errors.New("serve event forwarding: unexpected accepted profile")
	}
	switch ctrl.Kind {
	case eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK:
		if len(ctrl.NackBatchRanges) != 0 {
			return errors.New("serve event forwarding: ACK contains NACK ranges")
		}
	case eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK:
		if len(ctrl.NackBatchRanges) == 0 {
			return errors.New("serve event forwarding: empty NACK ranges")
		}
	case eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW:
		if ctrl.CumulativeAckSequence != 0 || len(ctrl.NackBatchRanges) != 0 {
			return errors.New("serve event forwarding: flow control contains acknowledgement")
		}
	default:
		return errors.New("serve event forwarding: unknown control kind")
	}
	return nil
}

type controlResult struct {
	control *eventsv1.EventIngressControl
	err     error
}

func receiveControls(ctx context.Context, stream Stream, output chan<- controlResult, received, exited func()) error {
	if exited != nil {
		defer exited()
	}
	for {
		ctrl, err := stream.Recv()
		select {
		case output <- controlResult{control: ctrl, err: err}:
			if received != nil {
				received()
			}
		case <-ctx.Done():
			if err != nil {
				return err
			}
			if _, verified := stream.(authenticatedRejectionStream); verified {
				// Cancellation may meet a buffered nonterminal control while
				// the final status is still unread. This remains the sole Recv
				// owner; the canceled RPC bounds draining its buffered controls.
				return receiveTerminalStatus(stream)
			}
			return ctx.Err()
		}
		if err != nil {
			return err
		}
	}
}

// receiveTerminalStatus is called only by the sole receive owner after RPC
// cancellation. Buffered controls cannot hide the actual observed final status.
func receiveTerminalStatus(stream Stream) error {
	for {
		if _, err := stream.Recv(); err != nil {
			return err
		}
	}
}

func (c *Client) notify() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) reportLoss(kind eventsv1.LossKind, count uint64) {
	if count > 0 && c.config.OnLoss != nil {
		c.config.OnLoss(kind, count)
	}
}
