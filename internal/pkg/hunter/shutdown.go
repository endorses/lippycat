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
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
)

type shutdownCancellation struct{ cancel context.CancelFunc }

type hunterShutdownState struct {
	authorityRevoked atomic.Bool
	responsibility   atomic.Pointer[string]
	request          context.Context
	coordinator      *huntershutdown.Coordinator
	control          atomic.Pointer[shutdownCancellation]
	route            atomic.Pointer[connection.Manager]
	sourceDone       chan struct{}
	mu               sync.Mutex
	cleanupErr       error
	drainErr         error
	result           error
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
	coordinator, err := huntershutdown.New(huntershutdown.Limits{DrainTimeout: h.config.ShutdownDrainTimeout, Timeout: h.config.ShutdownTimeout}, h.shutdownClock)
	if err != nil {
		h.finishRun()
		return err
	}
	state := &hunterShutdownState{coordinator: coordinator, request: ctx, sourceDone: make(chan struct{})}
	initialResponsibility := "run initialization or packet processing"
	state.responsibility.Store(&initialResponsibility)
	h.shutdown.Store(state)
	h.lifecycleMu.Lock()
	h.runDone = make(chan struct{})
	done := h.runDone
	h.lifecycleMu.Unlock()
	callbackDone := make(chan struct{})
	stopCallback := context.AfterFunc(ctx, func() {
		defer close(callbackDone)
		h.requestShutdown()
	})
	if ctx.Err() != nil {
		h.requestShutdown()
	}
	go h.stopSourceForDrain(state)
	go func() {
		<-coordinator.DrainDone()
		h.CancelAcceptedWork()
		if coordinator.DrainExpired() {
			state.cancelControl()
		}
		<-coordinator.TotalDone()
		state.cancelControl()
	}()
	go func() {
		runErr := run(ctx)
		if ctx.Err() != nil && onlyCancellation(runErr) && (h.captureManager == nil || !h.captureManager.IsOffline()) {
			runErr = nil
		}
		h.beginShutdownCleanup()
		if !stopCallback() {
			<-callbackDone
		}
		state.cancelControl()
		if err := h.finishCommandCleanup(); err != nil {
			runErr = errors.Join(runErr, err)
		}
		// Include final retries/resource release in this same actual owner's
		// total budget. Later Close calls share this result without more I/O.
		h.lifecycleMu.Lock()
		h.lifecycleCloseDone = make(chan struct{})
		closeDone := h.lifecycleCloseDone
		h.lifecycleMu.Unlock()
		h.shutdownResponsibility("persistent resource cleanup")
		cleanupErr := h.recordShutdownCleanupError(h.closeResources())
		if cleanupErr != nil {
			runErr = errors.Join(runErr, cleanupErr)
		}
		h.lifecycleMu.Lock()
		h.lifecycleCloseErr = cleanupErr
		close(closeDone)
		h.lifecycleMu.Unlock()
		state.mu.Lock()
		state.result = runErr
		state.mu.Unlock()
		// Only this joined owner can release the lifecycle guard.
		h.finishRun()
		coordinator.Complete()
		close(done)
	}()
	select {
	case <-done:
		return h.shutdownResult(state, true)
	case <-coordinator.TotalDone():
		// Completion and the deadline can be ready together. The coordinator
		// records actual completion time, rather than observer scheduling time.
		select {
		case <-done:
			return h.shutdownResult(state, true)
		default:
		}
		if coordinator.TotalExpired() {
			h.CancelAcceptedWork()
			state.cancelControl()
			return h.shutdownResult(state, false)
		}
		<-done
		return h.shutdownResult(state, true)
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
	state.coordinator.Stop()
	if h.captureManager != nil {
		h.captureManager.StopAdmission()
	}
	if route := state.route.Load(); route != nil {
		route.BeginDrain()
	}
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
	if terminal := h.terminalError(); terminal != nil && !errors.Is(cause, terminal) {
		cause = errors.Join(cause, terminal)
	}
	if drainErr != nil {
		cause = errors.Join(cause, drainErr)
	}
	if cleanupErr != nil && !errors.Is(cause, cleanupErr) {
		cause = errors.Join(cause, cleanupErr)
	}
	if cause != nil || state.coordinator.DrainExpired() || state.coordinator.TotalExpired() {
		if requestCause != nil {
			cause = errors.Join(cause, requestCause)
		}
	}
	if state.coordinator.TotalExpired() || !joined {
		var responsibilities []string
		if !joined {
			if phase := state.responsibility.Load(); phase != nil {
				responsibilities = append(responsibilities, *phase)
			}
			responsibilities = append(responsibilities, "exclusive resource ownership retained until actual completion")
		}
		return &huntershutdown.Error{Outcome: huntershutdown.DeadlineExceeded, OwnerJoined: joined, Responsibilities: responsibilities, Cause: cause}
	}
	if drainErr != nil || state.coordinator.DrainExpired() {
		return &huntershutdown.Error{Outcome: huntershutdown.IncompleteDelivery, OwnerJoined: true, Responsibilities: []string{"selected output did not settle"}, Cause: cause}
	}
	if cleanupErr != nil {
		return &huntershutdown.Error{Outcome: huntershutdown.CleanupFailure, OwnerJoined: true, Cause: cause}
	}
	return cause
}

func (h *Hunter) shutdownPublicationAllowed() bool {
	state := h.shutdown.Load()
	return state == nil || !state.coordinator.Aborted() && !state.coordinator.TotalExpired()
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
