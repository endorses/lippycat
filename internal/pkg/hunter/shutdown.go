//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/logger"
)

type shutdownCancellation struct{ cancel context.CancelFunc }

type hunterShutdownState struct {
	hunter             atomic.Pointer[Hunter]
	accepted           context.Context
	cancel             context.CancelFunc
	done               chan struct{}
	sourceOnce         sync.Once
	preparationCleanup []func() error // actual owner only
	preparationOnce    sync.Once
	preparationErr     error
	authorityRevoked   atomic.Bool
	responsibility     atomic.Pointer[string]
	request            context.Context
	coordinator        *huntershutdown.Coordinator
	control            atomic.Pointer[shutdownCancellation]
	route              atomic.Pointer[connection.Manager]
	sourceDone         chan struct{}
	mu                 sync.Mutex
	cleanupErr         error
	drainErr           error
	result             error
}

// PrepareRunContext gives accepted native workers a lifetime distinct from the
// stop request. It may be used by command setup before Start takes ownership.
func (h *Hunter) PrepareRunContext(parent context.Context) context.Context {
	h.lifecycleMu.Lock()
	defer h.lifecycleMu.Unlock()
	if h.ctx == nil {
		h.ctx, h.cancel = context.WithCancel(context.WithoutCancel(parent))
	}
	return h.ctx
}

func (h *Hunter) CancelAcceptedWork() {
	h.lifecycleMu.Lock()
	cancel := h.cancel
	h.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// RunDone signals actual resource-owner completion, including cleanup. A
// deadline result from Start does not close it. Nil means no run was started.
func (h *Hunter) RunDone() <-chan struct{} {
	h.lifecycleMu.Lock()
	defer h.lifecycleMu.Unlock()
	return h.runDone
}

func (h *Hunter) Start(ctx context.Context) error { return h.startOwned(ctx, h.run) }

// startOwned retains one actual owner even if its caller's total budget expires.
// The run function must join all its workers before returning.
func (h *Hunter) startOwned(ctx context.Context, run func(context.Context) error) error {
	if err := h.beginRun(); err != nil {
		return err
	}
	h.PrepareRunContext(ctx)
	state, err := newHunterShutdownState(ctx, h.config, h.shutdownClock, h.ctx, h.cancel)
	if err != nil {
		h.finishRun()
		return err
	}
	state.attach(h)
	return state.execute(func() error { return run(ctx) })
}

func newHunterShutdownState(ctx context.Context, config Config, clock pacing.Clock, accepted context.Context, cancel context.CancelFunc) (*hunterShutdownState, error) {
	coordinator, err := huntershutdown.New(huntershutdown.Limits{DrainTimeout: config.ShutdownDrainTimeout, Timeout: config.ShutdownTimeout}, clock)
	if err != nil {
		return nil, err
	}
	if accepted == nil {
		accepted, cancel = context.WithCancel(context.WithoutCancel(ctx))
	}
	state := &hunterShutdownState{coordinator: coordinator, request: ctx, accepted: accepted, cancel: cancel, done: make(chan struct{}), sourceDone: make(chan struct{})}
	state.phase("hunter construction")
	return state, nil
}

// attach publishes only a fully allocated capture manager. Constructor fields
// remain private to the actual owner; stop observers touch only this fixed gate.
func (s *hunterShutdownState) attach(h *Hunter) {
	h.ctx, h.cancel = s.accepted, s.cancel
	h.shutdown.Store(s)
	h.lifecycleMu.Lock()
	h.runDone = s.done
	oldCleanup := h.runCleanup
	h.runCleanup = func() error {
		var err error
		if oldCleanup != nil {
			err = oldCleanup()
		}
		return errors.Join(err, s.finishPreparationCleanup())
	}
	h.lifecycleMu.Unlock()
	s.hunter.Store(h)
	s.sourceOnce.Do(func() { go h.stopSourceForDrain(s) })
	if s.coordinator.Stopped() {
		s.requestStop()
	}
}

func (s *hunterShutdownState) phase(phase string) { s.responsibility.Store(&phase) }

func (s *hunterShutdownState) requestStop() {
	s.coordinator.Stop()
	if h := s.hunter.Load(); h != nil && h.captureManager != nil {
		h.captureManager.StopAdmission()
	}
	if route := s.route.Load(); route != nil {
		route.BeginDrain()
	}
}

func (s *hunterShutdownState) finishPreparationCleanup() error {
	s.preparationOnce.Do(func() {
		for i := len(s.preparationCleanup) - 1; i >= 0; i-- {
			s.preparationErr = errors.Join(s.preparationErr, s.preparationCleanup[i]())
		}
	})
	return s.preparationErr
}

// execute gives constructor, preparation, run and cleanup one actual owner. Its
// deadline observer never acquires or closes partially constructed resources.
func (s *hunterShutdownState) execute(run func() error) error {
	callbackDone := make(chan struct{})
	stopCallback := context.AfterFunc(s.request, func() { defer close(callbackDone); s.requestStop() })
	if s.request.Err() != nil {
		s.requestStop()
	}
	go func() {
		<-s.coordinator.DrainDone()
		s.cancel()
		if s.coordinator.DrainExpired() {
			s.cancelControl()
		}
		<-s.coordinator.TotalDone()
		s.cancelControl()
	}()
	go func() {
		runErr := run()
		h := s.hunter.Load()
		if s.request.Err() != nil && onlyCancellation(runErr) && (h == nil || h.captureManager == nil || !h.captureManager.IsOffline()) {
			runErr = nil
		}
		if h != nil {
			h.beginShutdownCleanup()
		} else {
			s.requestStop()
			s.sourceOnce.Do(func() { close(s.sourceDone) })
			s.coordinator.FinishDrain()
			s.cancel()
		}
		if !stopCallback() {
			<-callbackDone
		}
		s.cancelControl()
		if h != nil {
			// Run may have failed before its ordinary joins were installed. Join any
			// preparation-created source before native or session cleanup.
			if h.captureManager != nil {
				if err := h.captureManager.Quiesce(context.Background()); err != nil {
					runErr = errors.Join(runErr, err)
				}
				h.captureManager.Stop()
			}
			h.closeOwnedHTTPProcessor()
			nativeErr := h.recordShutdownCleanupError(h.finalizeCaptureProtocolPass())
			mediaErr := h.recordShutdownCleanupError(h.closeMediaRules())
			if err := errors.Join(nativeErr, mediaErr, h.finishCommandCleanup()); err != nil {
				runErr = errors.Join(runErr, err)
			}
			h.lifecycleMu.Lock()
			h.lifecycleCloseDone = make(chan struct{})
			closeDone := h.lifecycleCloseDone
			h.lifecycleMu.Unlock()
			s.phase("persistent resource cleanup")
			cleanupErr := h.recordShutdownCleanupError(h.closeResources())
			if cleanupErr != nil {
				runErr = errors.Join(runErr, cleanupErr)
			}
			h.lifecycleMu.Lock()
			h.lifecycleCloseErr = cleanupErr
			close(closeDone)
			h.lifecycleMu.Unlock()
			h.finishRun()
		} else {
			s.phase("preconstruction cleanup")
			cleanupErr := s.finishPreparationCleanup()
			s.mu.Lock()
			s.cleanupErr = errors.Join(s.cleanupErr, cleanupErr)
			s.mu.Unlock()
			if cleanupErr != nil {
				runErr = errors.Join(runErr, cleanupErr)
			}
		}
		s.mu.Lock()
		s.result = runErr
		s.mu.Unlock()
		s.coordinator.Complete()
		if s.coordinator.TotalExpired() && runErr != nil {
			logger.Error("Hunter cleanup completed after shutdown deadline", "error", runErr)
		}
		close(s.done)
	}()
	result := func(joined bool) error { return s.hunter.Load().shutdownResult(s, joined) }
	select {
	case <-s.done:
		return result(true)
	case <-s.coordinator.TotalDone():
		select {
		case <-s.done:
			return result(true)
		default:
		}
		if s.coordinator.TotalExpired() {
			s.cancel()
			s.cancelControl()
			return result(false)
		}
		<-s.done
		return result(true)
	}
}

func (s *hunterShutdownState) cancelControl() {
	if owner := s.control.Load(); owner != nil {
		owner.cancel()
	}
}

// requestShutdown is safe from a callback holding any source/store owner lock.
func (h *Hunter) requestShutdown() {
	state := h.shutdown.Load()
	if state == nil {
		return
	}
	state.requestStop()
}

func (h *Hunter) stopSourceForDrain(state *hunterShutdownState) {
	defer close(state.sourceDone)
	<-state.coordinator.StopRequested()
	if h.captureManager == nil {
		return
	}
	ctx := state.coordinator.DrainContext(h.ctx)
	if err := h.captureManager.Quiesce(ctx); err != nil {
		state.mu.Lock()
		state.drainErr = errors.Join(state.drainErr, fmt.Errorf("quiesce capture inputs: %w", err))
		state.mu.Unlock()
		return
	}
	if buffer := h.captureManager.GetPacketBuffer(); buffer != nil {
		buffer.CloseInputs()
	}
}

func (h *Hunter) shutdownDrainContext(parent context.Context) context.Context {
	if state := h.shutdown.Load(); state != nil {
		return state.coordinator.DrainContext(parent)
	}
	return parent
}

func (h *Hunter) shutdownTotalContext(parent context.Context) context.Context {
	if state := h.shutdown.Load(); state != nil {
		return state.coordinator.TotalContext(parent)
	}
	return parent
}

func (h *Hunter) beginShutdownCleanup() {
	h.shutdownResponsibility("capture input quiescence")
	state := h.shutdown.Load()
	if state == nil {
		return
	}
	h.requestShutdown()
	// A timed-out quiesce caller does not acquire its owner's resources.
	<-state.sourceDone
	state.coordinator.FinishDrain()
	h.CancelAcceptedWork()
}

func (h *Hunter) drainAcceptedWork() {
	h.shutdownResponsibility("accepted output finalization and delivery")
	state := h.shutdown.Load()
	ctx := state.coordinator.DrainContext(h.ctx)
	<-state.sourceDone
	var err error
	route := state.route.Load()
	mode := management.ForwardingMode_FORWARDING_MODE_UNSPECIFIED
	if route != nil {
		mode = route.AcceptedForwardingMode()
	}
	if mode == management.ForwardingMode_FORWARDING_MODE_EVENTS {
		err = h.drainAcceptedEvents(ctx)
	} else if h.bestEffortReplay != nil {
		if h.captureManager.Completion() != nil {
			err = h.finishFiniteBestEffortReplay(ctx)
		}
	} else if h.packetSpool != nil {
		// Dormant/recovered output has no new producer to seal. Its existing
		// durable frontier is already fixed; an empty blocked spool is settled.
		target := h.packetSpool.Status().LastSequence
		if h.reliablePacketProducer() != nil {
			target, err = h.waitReliablePacketProduction(ctx)
		}
		if err == nil {
			err = h.waitReliablePacketDelivery(ctx, target)
		}
		if producer := h.reliablePacketProducer(); producer != nil {
			err = errors.Join(err, producer.ReliableFiniteProductionError())
		}
	} else {
		err = forwarding.ErrDeliveryIncomplete
		if route != nil {
			if producer := route.GetForwardingManager(); producer != nil {
				select {
				case <-producer.ProductionDone():
					err = producer.WaitDelivery(ctx)
				case <-ctx.Done():
					err = ctx.Err()
				}
			}
		}
	}
	state.mu.Lock()
	state.drainErr = errors.Join(state.drainErr, err)
	state.mu.Unlock()
	state.coordinator.FinishDrain()
	h.CancelAcceptedWork()
}

func (h *Hunter) shutdownResult(state *hunterShutdownState, joined bool) error {
	state.mu.Lock()
	runErr, drainErr, cleanupErr := state.result, state.drainErr, state.cleanupErr
	var requestCause error
	if state.request != nil {
		requestCause = context.Cause(state.request)
	}
	state.mu.Unlock()
	cause := runErr
	if h != nil {
		if terminal := h.terminalError(); terminal != nil && !errors.Is(cause, terminal) {
			cause = errors.Join(cause, terminal)
		}
	}
	if drainErr != nil {
		cause = errors.Join(cause, drainErr)
	}
	if cleanupErr != nil && !errors.Is(cause, cleanupErr) {
		cause = errors.Join(cause, cleanupErr)
	}
	drainExpired := state.coordinator.DrainExpired()
	if drainExpired && !errors.Is(cause, context.DeadlineExceeded) {
		cause = errors.Join(cause, context.DeadlineExceeded)
	}
	totalExpired := state.coordinator.TotalExpired()
	if requestCause != nil && (cause != nil || totalExpired) {
		cause = errors.Join(cause, requestCause)
	}
	if totalExpired || !joined {
		var responsibilities []string
		if !joined {
			if phase := state.responsibility.Load(); phase != nil {
				responsibilities = append(responsibilities, *phase)
			}
			responsibilities = append(responsibilities, "exclusive resource ownership retained until actual completion")
		}
		return &huntershutdown.Error{Outcome: huntershutdown.DeadlineExceeded, OwnerJoined: joined, Responsibilities: responsibilities, Cause: cause}
	}
	if drainErr != nil || drainExpired {
		return &huntershutdown.Error{Outcome: huntershutdown.IncompleteDelivery, OwnerJoined: true, Responsibilities: []string{"selected output did not settle"}, Cause: cause}
	}
	if cleanupErr != nil {
		return &huntershutdown.Error{Outcome: huntershutdown.CleanupFailure, OwnerJoined: true, Cause: cause}
	}
	return cause
}

func (h *Hunter) shutdownPublicationAllowed() bool {
	return !h.shutdownPublicationEnded()
}

// A stop request still permits draining. Only a finished/aborted drain or an
// elapsed budget ends publication for every forwarding generation.
func (h *Hunter) shutdownPublicationEnded() bool {
	state := h.shutdown.Load()
	return state != nil && (state.coordinator.Aborted() || state.coordinator.TotalExpired())
}

// A changed authority cannot reopen source admission during drain. Fail closed
// instead of continuing under the previously accepted policy.
func (h *Hunter) guardShutdownPolicy() error {
	if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() {
		err := errors.New("authority change cannot be applied during hunter shutdown")
		state.authorityRevoked.Store(true)
		state.coordinator.Abort()
		h.failTerminal(err)
		return err
	}
	return nil
}

func (h *Hunter) recordShutdownCleanupError(err error) error {
	if err != nil {
		if state := h.shutdown.Load(); state != nil {
			state.mu.Lock()
			state.cleanupErr = errors.Join(state.cleanupErr, err)
			state.mu.Unlock()
		}
	}
	return err
}

// ConfigureRunCleanup registers command-owned teardown before Start. The actual
// run owner invokes it after worker joins and before releasing persistent stores.
func (h *Hunter) ConfigureRunCleanup(cleanup func() error) error {
	h.lifecycleMu.Lock()
	defer h.lifecycleMu.Unlock()
	if h.lifecycleStarted || h.lifecycleCloseDone != nil {
		return errors.New("run cleanup must be configured before Start")
	}
	if h.runCleanup != nil {
		return errors.New("run cleanup is already configured")
	}
	h.runCleanup = cleanup
	return nil
}

func (h *Hunter) shutdownEventPublicationAllowed() bool {
	state := h.shutdown.Load()
	return state == nil || !state.authorityRevoked.Load() && !state.coordinator.DrainExpired() && !state.coordinator.TotalExpired()
}

func (h *Hunter) finishCommandCleanup() error {
	h.runCleanupOnce.Do(func() {
		h.shutdownResponsibility("command cleanup")
		if h.runCleanup != nil {
			h.runCleanupErr = h.recordShutdownCleanupError(h.runCleanup())
		}
	})
	return h.runCleanupErr
}

func (h *Hunter) shutdownResponsibility(phase string) {
	if state := h.shutdown.Load(); state != nil {
		state.responsibility.Store(&phase)
	}
}
