package events

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

var ErrDispatcherStarted = errors.New("event dispatcher already started")

type Config struct {
	// OnTerminalError receives the first terminal sink or reported assignment
	// failure after admission is fenced and before error logging. It runs on a
	// sink worker or producer caller, after relevant admission locks are released.
	// It must return promptly, must not block, and must not call Stop or Close.
	OnTerminalError func(error)

	QueueSize       int
	SinkQueueSize   int
	DropPolicy      DropPolicy
	WarningInterval time.Duration
	Logger          *slog.Logger
	Producer        IdentityAssigner
}

type IdentityAssigner interface {
	Assign(Event) Event
}

// AssignmentErrorReporter optionally identifies a terminal failure after an
// assigner could not provide valid delivery identity.
type AssignmentErrorReporter interface{ AssignmentError() error }

// fenceTerminal selects the first failure. Notifications are delivered only
// after admission locks are released (or directly on a sink worker).
func (d *Dispatcher) fenceTerminal(err error) error {
	if err != nil && d.terminal.CompareAndSwap(false, true) {
		return err
	}
	return nil
}
func (d *Dispatcher) notifyTerminal(err error) {
	if err != nil && d.cfg.OnTerminalError != nil {
		d.cfg.OnTerminalError(err)
	}
}
func (d *Dispatcher) assignmentFailure(input Event) error {
	if !supportsIdentityAssignment(input) {
		return nil
	}
	if reporter, ok := d.cfg.Producer.(AssignmentErrorReporter); ok {
		return d.fenceTerminal(reporter.AssignmentError())
	}
	return nil
}

type DropPolicy string

const (
	DropNew DropPolicy = "drop_new"
)

type QueueMetric struct {
	Name     string
	Depth    func() int
	Capacity func() int
	// FlowControl is false for best-effort sinks whose pressure must not slow
	// packet producers.
	FlowControl bool
}

type flowControlExcludedSink interface{ ExcludeFromFlowControl() }

// terminalSinkError marks a durable sink failure after which admitting more
// locally produced events would silently widen an unrecorded delivery gap.
type terminalSinkError interface{ TerminalSinkError() bool }

// failedEventSink records the exact identity of events that were already
// accepted before a terminal sink failure was observed.
type failedEventSink interface{ HandleFailedEvent(Event) }

// admissionAwareSink can reject work that predates a live-only consumer's
// admission boundary even when the event waited in a dispatcher sink queue.
type admissionAwareSink interface {
	HandleEventAdmitted(context.Context, Event, time.Time) error
}

// dropObserver is implemented by best-effort sinks that can surface a dropped
// dispatcher-to-sink item to their own consumers. It must not block.
type dropObserver interface {
	LockDropBoundary()
	HandleDroppedEventLocked(Event, time.Time)
	UnlockDropBoundary()
}

type Stats struct {
	// CounterEpoch changes with dispatcher replacement; never delta across epochs.
	CounterEpoch                                           string
	Enqueued, Dispatched, Dropped, SinkDropped, SinkErrors uint64
	// CountersSaturated is sticky for this dispatcher lifetime. A true value
	// qualifies cumulative counts as lower bounds, independently of queue gauges.
	CountersSaturated bool
	// Refusal/drop observations retain allocation stage. They include retryable
	// lossless refusal and sink fanout, so are not unique or final loss totals.
	UnassignedRefusals, AssignedRefusals uint64
	RefusalCountersSaturated             bool
}

type dispatchItem struct {
	event      Event
	admittedAt time.Time
	barrier    chan struct{}
	lossless   bool
}
type sinkItem struct {
	event      Event
	admittedAt time.Time
	barrier    chan struct{}
}
type registration struct {
	sink  Sink
	kinds map[Kind]struct{}
	queue chan sinkItem
}

type Dispatcher struct {
	counterEpoch                                           string
	cfg                                                    Config
	queue                                                  chan dispatchItem
	mu                                                     sync.RWMutex
	admissionMu                                            sync.Mutex
	losslessAdmission                                      chan struct{}
	stopping                                               chan struct{}
	stopAdmission                                          sync.Once
	registrations                                          []*registration
	started, stopped                                       bool
	ctx                                                    context.Context
	cancel                                                 context.CancelFunc
	dispatchWG, sinkWG                                     sync.WaitGroup
	enqueued, dispatched, dropped, sinkDropped, sinkErrors atomic.Uint64
	unassignedDropped, assignedDropped                     atomic.Uint64
	lossCountersSaturated                                  atomic.Bool
	countersSaturated                                      atomic.Bool
	terminal                                               atomic.Bool
}

func NewDispatcher(cfg Config) (*Dispatcher, error) {
	if cfg.QueueSize <= 0 {
		return nil, fmt.Errorf("event queue size must be positive")
	}
	if cfg.SinkQueueSize <= 0 {
		cfg.SinkQueueSize = cfg.QueueSize
	}
	if cfg.DropPolicy == "" {
		cfg.DropPolicy = DropNew
	}
	if cfg.DropPolicy != DropNew {
		return nil, fmt.Errorf("unsupported event drop policy %q", cfg.DropPolicy)
	}
	if cfg.WarningInterval <= 0 {
		cfg.WarningInterval = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = logger.Get()
	}
	return &Dispatcher{counterEpoch: rand.Text(), cfg: cfg, queue: make(chan dispatchItem, cfg.QueueSize), stopping: make(chan struct{}), losslessAdmission: make(chan struct{}, 1)}, nil
}

// Register subscribes sink to kinds. An empty kind list subscribes to all events.
// Registration is restricted to before Start so routing remains race-free.
func (d *Dispatcher) Register(sink Sink, kinds ...Kind) error {
	if sink == nil {
		return fmt.Errorf("register event sink: nil sink")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started {
		return ErrDispatcherStarted
	}
	set := make(map[Kind]struct{}, len(kinds))
	for _, kind := range kinds {
		set[kind] = struct{}{}
	}
	d.registrations = append(d.registrations, &registration{sink: sink, kinds: set, queue: make(chan sinkItem, d.cfg.SinkQueueSize)})
	return nil
}

func (d *Dispatcher) Start(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started {
		return ErrDispatcherStarted
	}
	if d.stopped {
		return fmt.Errorf("event dispatcher cannot be restarted after stop")
	}
	d.started = true
	d.ctx, d.cancel = context.WithCancel(ctx)
	for _, reg := range d.registrations {
		d.sinkWG.Add(1)
		go d.runSink(reg)
	}
	d.dispatchWG.Add(1)
	go d.runDispatcher()
	return nil
}

// AssignIdentity reserves delivery identity before local side-effect admission.
// It neither publishes the event nor grants authority to invoke an action.
// Assign preserves already valid identities, so later queue admission is stable.
func (d *Dispatcher) AssignIdentity(ev Event) Event {
	var terminalErr error
	defer func() { d.notifyTerminal(terminalErr) }()
	if isNilEvent(ev) {
		return nil
	}
	d.admissionMu.Lock()
	defer d.admissionMu.Unlock()
	if d.cfg.Producer != nil {
		assigned := d.cfg.Producer.Assign(ev)
		if isNilEvent(assigned) || !hasDeliveryIdentity(assigned.Envelope()) {
			terminalErr = d.assignmentFailure(ev)
			d.recordLossIdentity(ev)
		}
		return assigned
	}
	return ev
}

// Enqueue never waits for a sink or for queue space.
func (d *Dispatcher) Enqueue(ev Event) bool {
	var terminalErr error
	defer func() { d.notifyTerminal(terminalErr) }()
	if isNilEvent(ev) {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.started || d.stopped {
		d.refuseEvent(ev)
		return false
	}
	d.admissionMu.Lock()
	defer d.admissionMu.Unlock()
	if d.cfg.Producer != nil {
		input := ev
		ev = d.cfg.Producer.Assign(ev)
		if isNilEvent(ev) || !hasDeliveryIdentity(ev.Envelope()) {
			terminalErr = d.assignmentFailure(input)
			d.refuseEvent(input)
			return false
		}
	}
	item := dispatchItem{event: ev, admittedAt: time.Now()}
	observers := d.lockDropObservers(ev)
	defer unlockDropObservers(observers)
	if d.terminal.Load() {
		d.addCounter(&d.dropped, 1)
		d.recordLossIdentity(ev)
		notifyDropObserversLocked(observers, ev, item.admittedAt)
		return false
	}
	select {
	case d.queue <- item:
		d.addCounter(&d.enqueued, 1)
		return true
	default:
		d.addCounter(&d.dropped, 1)
		d.recordLossIdentity(ev)
		notifyDropObserversLocked(observers, ev, item.admittedAt)
		return false
	}
}

// EnqueueBatch admits all events atomically with respect to other producers.
// It returns false without admitting any event when the queue lacks capacity.
// This is used by transports whose ACK boundary is whole-batch queue admission.
func (d *Dispatcher) EnqueueBatch(input []Event) bool {
	var terminalErr error
	defer func() { d.notifyTerminal(terminalErr) }()
	if len(input) == 0 {
		return true
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.started || d.stopped {
		return false
	}
	d.admissionMu.Lock()
	defer d.admissionMu.Unlock()
	events := make([]Event, 0, len(input))
	allocated := make([]Event, 0, len(input))
	for _, event := range input {
		if isNilEvent(event) {
			for _, assigned := range allocated {
				d.refuseEvent(assigned)
			}
			return false
		}
		if d.cfg.Producer != nil {
			original := event
			event = d.cfg.Producer.Assign(event)
			if isNilEvent(event) || !hasDeliveryIdentity(event.Envelope()) {
				terminalErr = d.assignmentFailure(original)
				for _, assigned := range allocated {
					d.refuseEvent(assigned)
				}
				d.recordRefusal(original, false)
				return false
			}
			if !hasDeliveryIdentity(original.Envelope()) {
				allocated = append(allocated, event)
			}
		}
		events = append(events, event)
	}
	if d.terminal.Load() {
		for _, event := range allocated {
			d.refuseEvent(event)
		}
		return false
	}
	if cap(d.queue)-len(d.queue) < len(events) {
		for _, event := range allocated {
			d.refuseEvent(event)
		}
		return false
	}
	now := time.Now()
	for _, event := range events {
		d.queue <- dispatchItem{event: event, admittedAt: now}
	}
	d.addCounter(&d.enqueued, uint64(len(events)))
	return true
}

// refuseEvent runs while the caller holds the registration read lock. Only an
// already allocated identity reaches exact loss observers; an unassigned event
// remains a count-only observation. Terminal callbacks remain deferred until
// admission and registration locks have been released.
func (d *Dispatcher) refuseEvent(event Event) {
	d.recordRefusal(event, true)
}

func (d *Dispatcher) recordRefusal(event Event, notifyExact bool) {
	if isNilEvent(event) {
		return
	}
	d.addCounter(&d.dropped, 1)
	d.recordLossIdentity(event)
	if !notifyExact || !hasDeliveryIdentity(event.Envelope()) {
		return
	}
	observers := d.lockDropObservers(event)
	defer unlockDropObservers(observers)
	notifyDropObserversLocked(observers, event, time.Now())
}

func (d *Dispatcher) recordLossIdentity(event Event) {
	if isNilEvent(event) {
		return
	}
	counter := &d.unassignedDropped
	if hasDeliveryIdentity(event.Envelope()) {
		counter = &d.assignedDropped
	}
	counterutil.AddWithMarker(counter, 1, func() {
		d.countersSaturated.Store(true)
		d.lossCountersSaturated.Store(true)
	})
}

func (d *Dispatcher) addCounter(counter *atomic.Uint64, delta uint64) {
	counterutil.Add(counter, delta, &d.countersSaturated)
}

// notifyDropObservers lets best-effort transports report an explicit gap for
// an event rejected at the dispatcher's admission queue. The event already has
// delivery identity at this point, so observers can preserve its exact lost
// sequence. Implementations must not block.
func (d *Dispatcher) lockDropObservers(ev Event) []dropObserver {
	observers := make([]dropObserver, 0, len(d.registrations))
	for _, reg := range d.registrations {
		if len(reg.kinds) > 0 {
			if _, ok := reg.kinds[ev.Kind()]; !ok {
				continue
			}
		}
		if observer, ok := reg.sink.(dropObserver); ok {
			observer.LockDropBoundary()
			observers = append(observers, observer)
		}
	}
	return observers
}

func notifyDropObserversLocked(observers []dropObserver, ev Event, admittedAt time.Time) {
	for _, observer := range observers {
		observer.HandleDroppedEventLocked(ev, admittedAt)
	}
}

func unlockDropObservers(observers []dropObserver) {
	for index := len(observers) - 1; index >= 0; index-- {
		observers[index].UnlockDropBoundary()
	}
}

func hasDeliveryIdentity(env Envelope) bool {
	return HasValidDeliveryIdentity(env)
}

func (d *Dispatcher) runDispatcher() {
	defer d.dispatchWG.Done()
	ticker := time.NewTicker(d.cfg.WarningInterval)
	defer ticker.Stop()
	var previousDropped, previousSinkDropped uint64
	for {
		select {
		case item, ok := <-d.queue:
			if !ok {
				for _, reg := range d.registrations {
					close(reg.queue)
				}
				return
			}
			if item.barrier != nil {
				for _, reg := range d.registrations {
					reg.queue <- sinkItem{barrier: item.barrier}
				}
				continue
			}
			ev := item.event
			for _, reg := range d.registrations {
				if len(reg.kinds) > 0 {
					if _, ok := reg.kinds[ev.Kind()]; !ok {
						continue
					}
				}
				if item.lossless {
					// Accepted offline work is drained even after admission is
					// canceled. Backpressure bounds both dispatcher and sink queues.
					reg.queue <- sinkItem{event: ev, admittedAt: item.admittedAt}
					d.addCounter(&d.dispatched, 1)
					continue
				}
				observer, observesDrops := reg.sink.(dropObserver)
				if observesDrops {
					observer.LockDropBoundary()
				}
				select {
				case reg.queue <- sinkItem{event: ev, admittedAt: item.admittedAt}:
					d.addCounter(&d.dispatched, 1)
				default:
					d.addCounter(&d.sinkDropped, 1)
					d.recordLossIdentity(ev)
					if observesDrops {
						observer.HandleDroppedEventLocked(ev, item.admittedAt)
					}
				}
				if observesDrops {
					observer.UnlockDropBoundary()
				}
			}
		case <-ticker.C:
			dropped, sinkDropped := d.dropped.Load(), d.sinkDropped.Load()
			if dropped > previousDropped || sinkDropped > previousSinkDropped {
				d.cfg.Logger.Warn("normalized protocol events dropped", "dispatcher_dropped", dropped-previousDropped, "sink_dropped", sinkDropped-previousSinkDropped)
			}
			previousDropped, previousSinkDropped = dropped, sinkDropped
		}
	}
}

func (d *Dispatcher) runSink(reg *registration) {
	defer d.sinkWG.Done()
	failed := false
	for item := range reg.queue {
		if item.barrier != nil {
			item.barrier <- struct{}{}
			continue
		}
		if failed {
			if sink, ok := reg.sink.(failedEventSink); ok {
				sink.HandleFailedEvent(item.event)
			}
			continue
		}
		var err error
		if sink, ok := reg.sink.(admissionAwareSink); ok {
			err = sink.HandleEventAdmitted(d.ctx, item.event, item.admittedAt)
		} else {
			err = reg.sink.HandleEvent(d.ctx, item.event)
		}
		if err != nil {
			var terminal terminalSinkError
			if errors.As(err, &terminal) && terminal.TerminalSinkError() {
				first := d.fenceTerminal(err)
				failed = true
				d.notifyTerminal(first)
			}
			// Publish the admission boundary before reporting the failure. A
			// logger may block, and observers of SinkErrors must already see
			// terminal failures reject new work.
			d.addCounter(&d.sinkErrors, 1)
			d.cfg.Logger.Error("normalized event sink failed", "kind", item.event.Kind(), "error", err)
		}
	}
}

// Stop drains accepted events, then flushes every sink. It does not close sinks.
func (d *Dispatcher) Stop(ctx context.Context) error {
	// Wake blocked lossless producers before waiting for their read locks.
	d.stopAdmission.Do(func() { close(d.stopping) })
	d.mu.Lock()
	if !d.started {
		d.stopped = true
		d.mu.Unlock()
		return nil
	}
	if d.stopped {
		d.mu.Unlock()
		return nil
	}
	d.stopped = true
	close(d.queue)
	d.mu.Unlock()
	if err := waitGroup(ctx, &d.dispatchWG); err != nil {
		d.cancel()
		return fmt.Errorf("drain event dispatcher: %w", err)
	}
	if err := waitGroup(ctx, &d.sinkWG); err != nil {
		d.cancel()
		return fmt.Errorf("drain event sinks: %w", err)
	}
	var result error
	for _, reg := range d.registrations {
		if err := reg.sink.Flush(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("flush event sink: %w", err))
		}
	}
	d.cancel()
	return result
}

// Flush waits for all events accepted before the call, then flushes sinks.
func (d *Dispatcher) Flush(ctx context.Context) error {
	d.mu.RLock()
	if !d.started || d.stopped {
		d.mu.RUnlock()
		return nil
	}
	barrier := make(chan struct{}, len(d.registrations))
	select {
	case d.queue <- dispatchItem{barrier: barrier}:
		d.mu.RUnlock()
	case <-ctx.Done():
		d.mu.RUnlock()
		return fmt.Errorf("queue event flush barrier: %w", ctx.Err())
	case <-d.ctx.Done():
		d.mu.RUnlock()
		return fmt.Errorf("queue event flush barrier: %w", d.ctx.Err())
	case <-d.stopping:
		d.mu.RUnlock()
		return errors.New("queue event flush barrier: dispatcher stopping")
	}
	for range d.registrations {
		select {
		case <-barrier:
		case <-ctx.Done():
			return fmt.Errorf("wait for event flush barrier: %w", ctx.Err())
		case <-d.ctx.Done():
			return fmt.Errorf("wait for event flush barrier: %w", d.ctx.Err())
		}
	}
	var result error
	for _, reg := range d.registrations {
		if err := reg.sink.Flush(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("flush event sink: %w", err))
		}
	}
	return result
}

func (d *Dispatcher) Close(ctx context.Context) error {
	result := d.Stop(ctx)
	for _, reg := range d.registrations {
		if err := reg.sink.Close(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("close event sink: %w", err))
		}
	}
	return result
}

func (d *Dispatcher) QueueDepth() int    { return len(d.queue) }
func (d *Dispatcher) QueueCapacity() int { return cap(d.queue) }
func (d *Dispatcher) QueueMetrics() []QueueMetric {
	d.mu.RLock()
	defer d.mu.RUnlock()
	metrics := []QueueMetric{{Name: "events", Depth: d.QueueDepth, Capacity: d.QueueCapacity, FlowControl: true}}
	for i, reg := range d.registrations {
		queue := reg.queue
		_, excluded := reg.sink.(flowControlExcludedSink)
		metrics = append(metrics, QueueMetric{Name: fmt.Sprintf("event_sink_%d", i), Depth: func() int { return len(queue) }, Capacity: func() int { return cap(queue) }, FlowControl: !excluded})
	}
	return metrics
}
func (d *Dispatcher) Stats() Stats {
	return Stats{CounterEpoch: d.counterEpoch, Enqueued: d.enqueued.Load(), Dispatched: d.dispatched.Load(), Dropped: d.dropped.Load(), SinkDropped: d.sinkDropped.Load(), SinkErrors: d.sinkErrors.Load(), UnassignedRefusals: d.unassignedDropped.Load(), AssignedRefusals: d.assignedDropped.Load(), RefusalCountersSaturated: d.lossCountersSaturated.Load(), CountersSaturated: d.countersSaturated.Load()}
}

func waitGroup(ctx context.Context, wg *sync.WaitGroup) error {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
