// Package sipflow composes output-neutral SIP parsing, dialog selection, call
// registry updates, and independently buffered sinks.
package sipflow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"unsafe"
)

var (
	ErrStarted    = errors.New("SIP orchestrator already started")
	ErrNotStarted = errors.New("SIP orchestrator not started")
	ErrClosed     = errors.New("SIP orchestrator closed")
)

// Message is exactly one framed SIP message and its selection context.
type Message struct {
	// Retention and EnvelopeRetention are borrowed input claims. Analyze retains
	// independent references before any asynchronous result can outlive its caller.
	Retention         *sipretention.Lease
	EnvelopeRetention *sipretention.Lease
	Payload           []byte
	// Event carries a parser result produced by an ingress/framing layer. When
	// present Analyze uses it directly and does not parse Payload again.
	Event *sharedsip.Event
	// ExpectedCallID, when set by a framing layer, must match the parsed value
	// before selection or registry mutation.
	ExpectedCallID   string
	Envelope         *pipeline.PacketEnvelope
	ParseOptions     sharedsip.ParseOptions
	FilterConfigured bool
	DirectMatch      bool
	// Match evaluates topology-specific filters against the already parsed
	// message. It avoids forcing adapters to parse SIP a second time.
	Match func(sharedsip.Event) bool
	// Validate applies topology security policy after the single shared parse and
	// before selection or registry mutation.
	Validate func(sharedsip.Event) error
	// ObserveMedia lets an authenticated lifetime owner keep accepted signaling
	// out of media observation after validating its transaction and dialog.
	ObserveMedia func() bool
}

// Registry owns call state. Observe runs for selected messages before they are
// published. Complete runs after every sink has handled or dropped a terminal
// result, preserving final-message ordering.
type Registry interface {
	Observe(pipeline.SIPResult) (RegistryObservation, error)
	Complete(callID string, at time.Time) ([]pipeline.CallLifecycleObservation, error)
}

// RegistryObservation enriches a domain result and may carry an adapter-owned
// value to its sinks. Attachment is deliberately opaque: protobuf conversion
// and other topology details remain outside this package.
type RegistryObservation struct {
	// Stateless exports a direct result without granting or completing dialog ownership.
	Stateless bool
	// SkipMetadataObserver retains the output decision without publishing new media evidence.
	SkipMetadataObserver bool
	Lifecycle            []pipeline.CallLifecycleObservation
	MatchedFilterIDs     []string
	Attachment           any
}

// SelectionStore retains the sticky selection decision for a dialog. Its
// implementation is topology-owned so its lifetime and bounds are explicit.
type SelectionStore interface {
	Selected(callID string) bool
	MarkSelected(callID string)
	Forget(callID string)
}

// Sink consumes selected SIP results. It must describe delivery using the
// pipeline's typed result contract.
type Sink interface {
	HandleSIP(context.Context, SinkInput) pipeline.Result
}

// RetainedSinkAttachment lets a sink delivery own an independent reference to
// opaque backing until the queue settles it. Retain must not block.
type RetainedSinkAttachment interface {
	RetainForSIPSink() (attachment any, release func(), err error)
}

type SinkInput struct {
	Retention  *RetainedResult
	Result     pipeline.SIPResult
	Attachment any
}

// CompletionPolicy identifies messages that end a dialog. Completion occurs
// after sink delivery, never before the terminal message is visible to sinks.
type CompletionPolicy interface {
	Completes(sharedsip.Event) bool
}

// DialogCompletionPolicy completes on BYE/CANCEL requests and their final
// responses. Deployments needing time-wait can supply a different policy.
type DialogCompletionPolicy struct{}

func (DialogCompletionPolicy) Completes(event sharedsip.Event) bool {
	if event.Method == "BYE" || event.Method == "CANCEL" {
		return true
	}
	return event.ResponseCode >= 200 && (event.CSeqMethod == "BYE" || event.CSeqMethod == "CANCEL")
}

// MetadataObserver observes only validated parsed metadata. Implementations
// must not retain payloads. Errors are exposed without changing SIP output
// selection: admission degradation is an independent runtime concern.
type MetadataObserver interface {
	ObserveValidated(pipeline.SIPResult) error
	Selected(pipeline.SIPResult) error
}

// ReceiptMetadataObserver attaches bounded receipt-time provenance to the
// validated result before selection or registry callbacks can delay it.
type ReceiptMetadataObserver interface {
	ObserveValidatedReceipt(*pipeline.SIPResult) error
	ObservationReceiptBytes() uint64
}

type Config struct {
	// DeferSelectionUntilRegistry keeps native stateless results ownership-neutral.
	// Legacy users retain pre-observation selection and metadata callbacks.
	DeferSelectionUntilRegistry bool
	OnSIPRetentionError         func(error)
	SIPRetention                *sipretention.Owner
	MetadataObserver            MetadataObserver
	SelectionPolicy             callregistry.SelectionPolicy
	SelectionStore              SelectionStore
	// SelectionKey privately scopes selection ownership without changing parsed SIP fields.
	SelectionKey func(pipeline.SIPResult) (string, error)
	Registry     Registry
	Completion   CompletionPolicy
}

// ProcessResult reports orchestration acceptance separately from asynchronous
// sink delivery. Sink enqueue outcomes are attributable by sink name.
type ProcessResult struct {
	retention     *RetainedResult
	MetadataError error
	SIP           pipeline.SIPResult
	Stage         pipeline.Result
	Sinks         map[string]pipeline.Result
	Attachment    any
	Terminal      bool
}

type sinkRegistration struct {
	name  string
	sink  Sink
	queue chan delivery
	stats sinkCounters
}

type delivery struct {
	drainDone         chan struct{}
	descriptor        *sipretention.Lease
	input             SinkInput
	done              func()
	releaseAttachment func()
}

type sinkCounters struct {
	accepted, filtered, dropped, retryable, permanent, shutdown atomic.Uint64
	queueFull, bufferFull, rateLimited, expired, shutdownDrop   atomic.Uint64
}

type SinkStats struct {
	Accepted, Filtered, Dropped                 uint64
	RetryableFailures, PermanentFailures        uint64
	Shutdown                                    uint64
	QueueFull, BufferFull, RateLimited, Expired uint64
	ShutdownDrops                               uint64
}

type Orchestrator struct {
	dispatchMu  sync.RWMutex
	workStarted atomic.Bool
	pendingMu   sync.Mutex
	pending     map[*RetainedResult]struct{}
	cfg         Config

	mu            sync.RWMutex
	sinks         []*sinkRegistration
	started       bool
	closed        bool
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	workerStop    chan struct{}
	detached      bool
	detachedDrain sync.Mutex
	detachedFault atomic.Pointer[detachedDeliveryFault]
}

func New(cfg Config) (*Orchestrator, error) {
	if cfg.SelectionPolicy == nil {
		cfg.SelectionPolicy = callregistry.StickySelectionPolicy{}
	}
	if cfg.SelectionStore == nil {
		return nil, fmt.Errorf("selection store is required")
	}
	if cfg.Completion == nil {
		cfg.Completion = DialogCompletionPolicy{}
	}
	return &Orchestrator{cfg: cfg}, nil
}

// RegisterSink adds a named, independently buffered sink before Start.
func (o *Orchestrator) RegisterSink(name string, sink Sink, queueSize int) error {
	if name == "" || sink == nil || queueSize <= 0 {
		return fmt.Errorf("sink name, implementation, and positive queue size are required")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.started || o.closed {
		if o.closed {
			return ErrClosed
		}
		return ErrStarted
	}
	for _, existing := range o.sinks {
		if existing.name == name {
			return fmt.Errorf("duplicate SIP sink %q", name)
		}
	}
	o.sinks = append(o.sinks, &sinkRegistration{name: name, sink: sink, queue: make(chan delivery, queueSize)})
	return nil
}

func (o *Orchestrator) Start(ctx context.Context) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.started {
		return ErrStarted
	}
	if o.closed {
		return ErrClosed
	}
	o.started = true
	o.ctx, o.cancel = context.WithCancel(ctx)
	o.workerStop = make(chan struct{})
	for _, registered := range o.sinks {
		o.wg.Add(1)
		go o.runSink(registered)
	}
	return nil
}

// Analyze synchronously parses and selects a message and updates call state.
// It does not publish to sinks, allowing topology adapters to buffer selected
// messages while preserving their parsed result and registry observation.
func (o *Orchestrator) Analyze(message Message) ProcessResult { return o.analyze(message, false) }

// Prepare validates and owns an output without changing local selection or
// registry state, for independent signalling export policies.
func (o *Orchestrator) Prepare(message Message) ProcessResult { return o.analyze(message, true) }

func (o *Orchestrator) analyze(message Message, prepare bool) (out ProcessResult) {
	o.mu.RLock()
	callback := o.cfg.OnSIPRetentionError
	var resourceErr error
	defer func() {
		if resourceErr != nil && callback != nil {
			callback(resourceErr)
		}
	}()
	defer o.mu.RUnlock()
	fail := func(err error) ProcessResult {
		resourceErr = err
		if o.detached {
			o.recordDetachedFailure(err)
		}
		return retentionFailure(err)
	}
	if !o.started {
		return ProcessResult{Stage: pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: ErrNotStarted}}
	}
	if o.closed || o.ctx.Err() != nil {
		return ProcessResult{Stage: pipeline.Result{Outcome: pipeline.OutcomeShutdown, DropReason: pipeline.DropShutdown, Err: ErrClosed}}
	}

	o.workStarted.Store(true)
	owner := o.cfg.SIPRetention
	var retainedLeases []*sipretention.Lease
	transferred := false
	defer func() {
		if !transferred && owner != nil && out.SIP.CallID != "" {
			retained, _ := o.retainedResult(retainedLeases)
			out.retention = retained
			transferred = true
		}
		if !transferred {
			for _, held := range retainedLeases {
				held.Release()
			}
		}
	}()
	if owner != nil {
		// Seven references cover descriptor, parser/envelope roots, parseworkspace,
		// independent result copies, registry attachment and aliased registry
		// state. Reserve storage before parsing or registry callbacks can allocate or mutate selected state.
		descriptor, err := owner.TryReserve(0, uint64(unsafe.Sizeof(RetainedResult{}))+7*uint64(unsafe.Sizeof((*sipretention.Lease)(nil)))+2*uint64(unsafe.Sizeof(uintptr(0))))
		if err != nil {
			return fail(err)
		}
		retainedLeases = make([]*sipretention.Lease, 0, 7)
		retainedLeases = append(retainedLeases, descriptor)
		for _, borrowed := range []*sipretention.Lease{message.Retention, message.EnvelopeRetention} {
			if borrowed == nil {
				continue
			}
			if borrowed.Owner() != owner {
				return fail(ErrRetainedInput)
			}
			held, err := borrowed.Retain()
			if err != nil {
				return fail(err)
			}
			retainedLeases = append(retainedLeases, held)
		}
		if message.Event != nil && message.Retention == nil {
			return fail(ErrRetainedInput)
		}
		if message.Event == nil {
			payload, metadata, err := sipretention.ParseWorkspaceCost(message.Payload)
			if err != nil {
				return fail(err)
			}
			if message.EnvelopeRetention == nil && message.Retention == nil {
				arrays := [][]byte{message.Payload}
				if message.Envelope != nil {
					arrays = append(arrays, message.Envelope.Data)
					if message.Envelope.Original != nil {
						arrays = append(arrays, message.Envelope.Original.Data())
					}
				}
				bytes, unionErr := payloadbudget.UnionBytes(arrays...)
				if unionErr != nil {
					return fail(unionErr)
				}
				payload += bytes
			}
			parseLease, err := owner.TryReserve(payload, metadata)
			if err != nil {
				return fail(err)
			}
			retainedLeases = append(retainedLeases, parseLease)
		}
	}

	var event sharedsip.Event
	var err error
	if message.Event != nil {
		event = *message.Event
	} else {
		event, err = sharedsip.Parse(message.Payload, message.ParseOptions)
	}
	if err != nil {
		outcome := pipeline.OutcomePermanentFailure
		if errors.Is(err, sharedsip.ErrNotSIP) {
			outcome = pipeline.OutcomeFiltered
		}
		return ProcessResult{Stage: pipeline.Result{Outcome: outcome, Err: err}}
	}
	if event.CallID == "" {
		return ProcessResult{Stage: pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: fmt.Errorf("SIP message has no Call-ID")}}
	}
	if owner != nil {
		cost, err := ResultRetentionCost(event, message.Envelope)
		if err != nil {
			return fail(err)
		}
		if observer, ok := o.cfg.MetadataObserver.(ReceiptMetadataObserver); ok && !prepare {
			cost.Metadata += observer.ObservationReceiptBytes()
		}
		copied, err := reserveCost(owner, cost)
		if err != nil {
			return fail(err)
		}
		retainedLeases = append(retainedLeases, copied)
	}
	result := pipeline.SIPResultFromEvent(event, message.Envelope)
	if message.Envelope != nil {
		result.MatchedFilterIDs = append([]string(nil), message.Envelope.MatchedFilterIDs...)
	}
	if message.ExpectedCallID != "" && event.CallID != message.ExpectedCallID {
		return ProcessResult{
			SIP: result,
			Stage: pipeline.Result{Outcome: pipeline.OutcomePermanentFailure,
				Err: fmt.Errorf("parsed SIP Call-ID does not match framed Call-ID")},
		}
	}
	if message.Validate != nil {
		if err := message.Validate(event); err != nil {
			return ProcessResult{SIP: result, Stage: pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: err}}
		}
	}
	if prepare {
		retained, err := o.retainedResult(retainedLeases)
		if err != nil {
			return fail(err)
		}
		transferred = true
		return ProcessResult{retention: retained, SIP: result, Stage: pipeline.Result{Outcome: pipeline.OutcomeAccepted}}
	}
	selectionKey := event.CallID
	if o.cfg.SelectionKey != nil {
		var err error
		selectionKey, err = o.cfg.SelectionKey(result)
		if err != nil {
			return ProcessResult{SIP: result, Stage: pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: err}}
		}
	}
	var metadataErr error
	observeMedia := message.ObserveMedia == nil || message.ObserveMedia()
	observeMetadata := func() {
		if !observeMedia || o.cfg.MetadataObserver == nil {
			return
		}
		if observer, ok := o.cfg.MetadataObserver.(ReceiptMetadataObserver); ok {
			metadataErr = observer.ObserveValidatedReceipt(&result)
		} else {
			metadataErr = o.cfg.MetadataObserver.ObserveValidated(result)
		}
	}
	if !o.cfg.DeferSelectionUntilRegistry {
		observeMetadata()
	}
	previouslySelected := o.cfg.SelectionStore.Selected(selectionKey)
	directMatch := message.DirectMatch
	if message.Match != nil {
		directMatch = directMatch || message.Match(event)
	}
	if !o.cfg.SelectionPolicy.Select(callregistry.SelectionInput{
		FilterConfigured:   message.FilterConfigured,
		DirectMatch:        directMatch,
		PreviouslySelected: previouslySelected,
	}) {
		if o.cfg.DeferSelectionUntilRegistry {
			observeMetadata()
		}
		return ProcessResult{SIP: result, MetadataError: metadataErr, Stage: pipeline.Result{Outcome: pipeline.OutcomeFiltered}}
	}
	var selectionLease *sipretention.Lease
	var selectedStore RetainedSelectionStore
	if owner != nil {
		var ok bool
		selectedStore, ok = o.cfg.SelectionStore.(RetainedSelectionStore)
		if !ok {
			return fail(ErrRetentionContract)
		}
		cost, err := selectedStore.SelectionRetentionCost(selectionKey)
		if err != nil {
			return fail(err)
		}
		selectionLease, err = reserveCost(owner, cost)
		if err != nil {
			return fail(err)
		}
		defer selectionLease.Release()
	}
	var registryLeases RegistryLeases
	if owner != nil && o.cfg.Registry != nil {
		planned, ok := o.cfg.Registry.(RetainedRegistry)
		if !ok {
			return fail(ErrRetentionContract)
		}
		plan, err := planned.RetentionPlan(result)
		if err != nil {
			return fail(err)
		}
		registryLeases.Attachment, err = reserveCost(owner, plan.Attachment)
		if err != nil {
			return fail(err)
		}
		retainedLeases = append(retainedLeases, registryLeases.Attachment)
		registryLeases.State, err = reserveCost(owner, plan.State)
		if err != nil {
			return fail(err)
		}
		retainedLeases = append(retainedLeases, registryLeases.State)
	}
	selectionMarked := false
	markSelection := func() error {
		if owner != nil {
			if err := selectedStore.MarkSelectedRetained(selectionKey, selectionLease); err != nil {
				return err
			}
		} else {
			o.cfg.SelectionStore.MarkSelected(selectionKey)
		}
		selectionMarked = true
		return nil
	}
	if !o.cfg.DeferSelectionUntilRegistry {
		if err := markSelection(); err != nil {
			return fail(err)
		}
	}
	if o.cfg.Registry != nil {
		var observation RegistryObservation
		var observeErr error
		if owner != nil {
			observation, observeErr = o.cfg.Registry.(RetainedRegistry).ObserveRetained(result, registryLeases)
		} else {
			observation, observeErr = o.cfg.Registry.Observe(result)
		}
		if observeErr != nil {
			if IsRetentionError(observeErr) {
				resourceErr = observeErr
			}
			if selectionMarked && !previouslySelected {
				o.cfg.SelectionStore.Forget(selectionKey)
			}
			return ProcessResult{SIP: result, MetadataError: metadataErr, Stage: pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: fmt.Errorf("observe SIP call: %w", observeErr)}}
		}
		if observation.Stateless && message.FilterConfigured && !directMatch {
			return ProcessResult{SIP: result, Stage: pipeline.Result{Outcome: pipeline.OutcomeFiltered}}
		}
		if o.cfg.DeferSelectionUntilRegistry && !observation.Stateless {
			if err := markSelection(); err != nil {
				return fail(err)
			}
			if !observation.SkipMetadataObserver {
				observeMetadata()
			}
		}
		result.Lifecycle = append(result.Lifecycle, observation.Lifecycle...)
		if len(observation.MatchedFilterIDs) > 0 {
			result.MatchedFilterIDs = append([]string(nil), observation.MatchedFilterIDs...)
		}
		if observeMedia && o.cfg.MetadataObserver != nil && !observation.Stateless && !observation.SkipMetadataObserver {
			metadataErr = errors.Join(metadataErr, o.cfg.MetadataObserver.Selected(result))
		}
		retained, retainErr := o.retainedResult(retainedLeases)
		if retainErr != nil {
			return fail(retainErr)
		}
		transferred = true
		return ProcessResult{retention: retained, SIP: result, MetadataError: metadataErr, Stage: pipeline.Result{Outcome: pipeline.OutcomeAccepted}, Attachment: observation.Attachment, Terminal: !observation.Stateless && o.cfg.Completion.Completes(event)}
	}
	if o.cfg.DeferSelectionUntilRegistry {
		if err := markSelection(); err != nil {
			return fail(err)
		}
		observeMetadata()
	}
	retained, retainErr := o.retainedResult(retainedLeases)
	if retainErr != nil {
		return fail(retainErr)
	}
	transferred = true
	return ProcessResult{retention: retained, SIP: result, MetadataError: metadataErr, Stage: pipeline.Result{Outcome: pipeline.OutcomeAccepted}, Terminal: o.cfg.Completion.Completes(event)}
}

// Dispatch offers an accepted analysis to every sink. A full sink queue does
// not block any other sink. Non-accepted analyses are returned unchanged.
func (o *Orchestrator) Dispatch(analysis ProcessResult) ProcessResult {
	o.dispatchMu.RLock()
	defer o.dispatchMu.RUnlock()
	if analysis.Stage.Outcome != pipeline.OutcomeAccepted {
		return analysis
	}
	defer analysis.Discard()

	o.mu.RLock()
	callback := o.cfg.OnSIPRetentionError
	var resourceErr error
	defer func() {
		if resourceErr != nil && callback != nil {
			callback(resourceErr)
		}
	}()
	defer o.mu.RUnlock()
	if !o.started {
		analysis.Stage = pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: ErrNotStarted}
		return analysis
	}
	if o.closed || o.ctx.Err() != nil {
		analysis.Stage = pipeline.Result{Outcome: pipeline.OutcomeShutdown, DropReason: pipeline.DropShutdown, Err: ErrClosed}
		return analysis
	}
	o.workStarted.Store(true)

	if o.cfg.SIPRetention != nil && (analysis.retention == nil || analysis.retention.Owner() != o.cfg.SIPRetention) {
		resourceErr = ErrRetentionContract
		if o.detached {
			o.recordDetachedFailure(resourceErr)
		}
		analysis.Stage = retentionFailure(resourceErr).Stage
		return analysis
	}

	var pending atomic.Int64
	callID, capturedAt := analysis.SIP.CallID, analysis.SIP.Timestamp
	selectionKey := callID
	if o.cfg.SelectionKey != nil {
		var err error
		selectionKey, err = o.cfg.SelectionKey(analysis.SIP)
		if err != nil {
			analysis.Stage = pipeline.Result{Outcome: pipeline.OutcomePermanentFailure, Err: err}
			return analysis
		}
	}

	completion := func() {
		if pending.Add(-1) != 0 {
			return
		}
		if o.cfg.Registry != nil {
			if _, err := o.cfg.Registry.Complete(callID, capturedAt); err != nil {
				logger.Error("Failed to complete SIP dialog",
					"operation", "post_sink_completion",
					"error", err)
			}
		}
		o.cfg.SelectionStore.Forget(selectionKey)
	}
	responses := make(map[string]pipeline.Result, len(o.sinks))
	if analysis.Terminal {
		pending.Store(int64(len(o.sinks)))
	}
	for _, registered := range o.sinks {
		held, retainErr := analysis.Retain()
		var descriptor *sipretention.Lease
		if retainErr == nil {
			descriptor, retainErr = o.cfg.SIPRetention.TryReserve(0, uint64(unsafe.Sizeof(delivery{})))
		}
		attachment := analysis.Attachment
		var releaseAttachment func()
		if owned, ok := attachment.(RetainedSinkAttachment); ok && retainErr == nil {
			attachment, releaseAttachment, retainErr = owned.RetainForSIPSink()
		}
		if retainErr != nil {
			if resourceErr == nil {
				resourceErr = retainErr
			}
			if releaseAttachment != nil {
				releaseAttachment()
			}
			descriptor.Release()
			held.Release()
			dropped := pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropBufferFull, Err: retainErr}
			if o.detached {
				o.recordDetachedFailure(retainErr)
			}
			registered.stats.record(dropped)
			responses[registered.name] = dropped
			if analysis.Terminal {
				completion()
			}
			continue
		}
		item := delivery{
			descriptor: descriptor, releaseAttachment: releaseAttachment,
			input: SinkInput{Retention: held, Result: analysis.SIP, Attachment: attachment},
		}
		if analysis.Terminal {
			item.done = completion
		}
		select {
		case registered.queue <- item:
			responses[registered.name] = pipeline.Result{Outcome: pipeline.OutcomeAccepted}
		default:
			dropped := pipeline.Result{Outcome: pipeline.OutcomeDropped, DropReason: pipeline.DropQueueFull}
			if o.detached {
				dropped.Err = ErrDetachedQueueFull
				o.recordDetachedFailure(dropped.Err)
			}
			registered.stats.record(dropped)
			responses[registered.name] = dropped
			if item.releaseAttachment != nil {
				item.releaseAttachment()
			}
			item.input.Retention.Release()
			item.descriptor.Release()
			if item.done != nil {
				item.done()
			}
		}
	}
	if analysis.Terminal && len(o.sinks) == 0 {
		if o.cfg.Registry != nil {
			if _, err := o.cfg.Registry.Complete(callID, capturedAt); err != nil {
				logger.Error("Failed to complete SIP dialog",
					"operation", "no_sink_completion",
					"error", err)
			}
		}
		o.cfg.SelectionStore.Forget(selectionKey)
	}
	analysis.Sinks = responses
	return analysis
}

// Process composes Analyze and Dispatch for modes that do not need an
// intermediate buffer.
func (o *Orchestrator) Process(message Message) ProcessResult {
	return o.Dispatch(o.Analyze(message))
}

func (o *Orchestrator) runSink(registered *sinkRegistration) {
	defer o.wg.Done()
	for {
		select {
		case <-o.workerStop:
			return
		case item, ok := <-registered.queue:
			if !ok {
				return
			}
			o.handleSinkDelivery(o.ctx, registered, item)
		}
	}
}

func (o *Orchestrator) handleSinkDelivery(ctx context.Context, registered *sinkRegistration, item delivery) error {
	if item.drainDone != nil {
		item.descriptor.Release()
		close(item.drainDone)
		return nil
	}
	result := registered.sink.HandleSIP(ctx, item.input)
	if IsRetentionError(result.Err) {
		o.mu.RLock()
		callback := o.cfg.OnSIPRetentionError
		o.mu.RUnlock()
		if callback != nil {
			callback(result.Err)
		}
	}
	settleSinkDelivery(registered, item, result)
	return result.Err
}

func settleSinkDelivery(registered *sinkRegistration, item delivery, result pipeline.Result) {
	registered.stats.record(result)
	if item.done != nil {
		item.done()
	}
	if item.releaseAttachment != nil {
		item.releaseAttachment()
	}
	item.input.Retention.Release()
	item.descriptor.Release()
}

// Close stops admission and joins sink work. A detached owner must drain its
// selected prefix before Close, which releases any remaining work as shutdown.
func (o *Orchestrator) Close() {
	o.dispatchMu.Lock()
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		o.dispatchMu.Unlock()
		o.wg.Wait()
		return
	}
	o.closed = true
	detached := o.detached
	if detached {
		o.wg.Add(1)
	}
	for _, registered := range o.sinks {
		close(registered.queue)
	}
	o.mu.Unlock()
	o.dispatchMu.Unlock()
	if detached {
		for _, registered := range o.sinks {
			for item := range registered.queue {
				settleSinkDelivery(registered, item, pipeline.Result{Outcome: pipeline.OutcomeShutdown, DropReason: pipeline.DropShutdown})
			}
		}
		o.wg.Done()
	}
	// Release one pending root at a time; shutdown needs no uncharged
	// temporary slice proportional to the number of undispatched analyses.
	for {
		o.pendingMu.Lock()
		var retained *RetainedResult
		for candidate := range o.pending {
			retained = candidate
			delete(o.pending, candidate)
			break
		}
		if retained == nil {
			o.pending = nil
		}
		o.pendingMu.Unlock()
		if retained == nil {
			break
		}
		retained.release(true)
	}
	o.wg.Wait()
	if retained, ok := o.cfg.SelectionStore.(interface{ CloseSelectionRetention() }); ok {
		retained.CloseSelectionRetention()
	}
	if o.cancel != nil {
		o.cancel()
	}
}

func (o *Orchestrator) Stats() map[string]SinkStats {
	o.mu.RLock()
	defer o.mu.RUnlock()
	stats := make(map[string]SinkStats, len(o.sinks))
	for _, registered := range o.sinks {
		stats[registered.name] = registered.stats.snapshot()
	}
	return stats
}

func (s *sinkCounters) record(result pipeline.Result) {
	switch result.Outcome {
	case pipeline.OutcomeAccepted:
		s.accepted.Add(1)
	case pipeline.OutcomeFiltered:
		s.filtered.Add(1)
	case pipeline.OutcomeDropped:
		s.dropped.Add(1)
	case pipeline.OutcomeRetryableFailure:
		s.retryable.Add(1)
	case pipeline.OutcomePermanentFailure:
		s.permanent.Add(1)
	case pipeline.OutcomeShutdown:
		s.shutdown.Add(1)
	}
	switch result.DropReason {
	case pipeline.DropQueueFull:
		s.queueFull.Add(1)
	case pipeline.DropBufferFull:
		s.bufferFull.Add(1)
	case pipeline.DropRateLimited:
		s.rateLimited.Add(1)
	case pipeline.DropExpired:
		s.expired.Add(1)
	case pipeline.DropShutdown:
		s.shutdownDrop.Add(1)
	}
}

func (s *sinkCounters) snapshot() SinkStats {
	return SinkStats{
		Accepted: s.accepted.Load(), Filtered: s.filtered.Load(), Dropped: s.dropped.Load(),
		RetryableFailures: s.retryable.Load(), PermanentFailures: s.permanent.Load(), Shutdown: s.shutdown.Load(),
		QueueFull: s.queueFull.Load(), BufferFull: s.bufferFull.Load(), RateLimited: s.rateLimited.Load(),
		Expired: s.expired.Load(), ShutdownDrops: s.shutdownDrop.Load(),
	}
}

// SetMetadataObserver wires an instance-owned optional observer. Hunter adapters
// without a Registry call Selected themselves after accepted associations exist.
func (o *Orchestrator) SetMetadataObserver(observer MetadataObserver) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return ErrClosed
	}
	o.cfg.MetadataObserver = observer
	return nil
}

// Drain waits for previously enqueued sink work without ending the capture.
// Callers must first join parser callbacks that have not yet reached Dispatch.
// It must not be called by a sink callback on this orchestrator.
func (o *Orchestrator) Drain(ctx context.Context) error {
	o.dispatchMu.RLock()
	defer o.dispatchMu.RUnlock()
	o.mu.RLock()
	if !o.started {
		o.mu.RUnlock()
		return ErrNotStarted
	}
	if o.closed {
		o.mu.RUnlock()
		return ErrClosed
	}
	if o.detached {
		o.mu.RUnlock()
		return ErrDetachedDrainRequired
	}
	sinks, owner, ownerCtx := o.sinks, o.cfg.SIPRetention, o.ctx
	o.mu.RUnlock()
	for _, sink := range sinks {
		// runtime/chan.go's hchan contains queue counters, buffer/type pointers,
		// two waiter-list pairs and its lock; 128 bytes covers the supported 32/64
		// bit header layouts. Unbuffered markers allocate no element backing array.
		worker, err := owner.TryReserve(0, uint64(unsafe.Sizeof(delivery{}))+128)
		if err != nil {
			return err
		}
		waiter, err := worker.Retain()
		if err != nil {
			worker.Release()
			return err
		}
		done := make(chan struct{})
		item := delivery{descriptor: worker, drainDone: done}
		select {
		case sink.queue <- item:
		case <-ctx.Done():
			worker.Release()
			waiter.Release()
			return ctx.Err()
		case <-ownerCtx.Done():
			worker.Release()
			waiter.Release()
			return ownerCtx.Err()
		}
		select {
		case <-done:
			waiter.Release()
		case <-ctx.Done():
			waiter.Release()
			return ctx.Err()
		case <-ownerCtx.Done():
			waiter.Release()
			return ownerCtx.Err()
		}
	}
	return nil
}
