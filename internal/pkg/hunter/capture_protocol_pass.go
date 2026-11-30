//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
)

// CaptureProtocolPass owns native protocol analysis for one capture pass. The
// processor and its workers are installed before ingress starts. FinishCapture
// joins normal EOF; Close releases that finished owner or aborts failed setup.
// Authority, filters and remote subscriptions belong to Hunter, not this owner.
type CaptureProtocolPass struct {
	Processor forwarding.PacketProcessor
	Start     func()
	// Close must cancel and join every native worker and forwarding callback,
	// even when it returns a cleanup error. Only quiescent resource cleanup
	// may remain retryable; a returned error must never leave callback producers.
	Close func() error
}

// CaptureProtocolPassFactory recreates native analysis using the unchanged
// configured policy and the current Hunter as forwarding/authorization owner.
// Its context owns native lifetime; bounded setup may cancel it before publication,
// but a successful rearm does not retain the setup operation deadline.
type CaptureProtocolPassFactory func(context.Context, *Hunter) (CaptureProtocolPass, error)

// CaptureProtocolClock supplies the live clock shared with capture and
// detection, or an independent replay clock for a newly constructed pass.
func (h *Hunter) CaptureProtocolClock() *observationclock.Clock {
	if h.IsOfflineCapture() {
		return observationclock.NewReplay()
	}
	return h.packetStartupClock
}

type captureProtocolPassState struct {
	mu        sync.Mutex
	factory   CaptureProtocolPassFactory
	current   *CaptureProtocolPass
	closed    bool
	finalized bool
	finalErr  error
}

// ConfigureCaptureProtocolPass installs the initial native owner before Start,
// except while reliable raw destination access is blocked: then it registers
// only the factory, since construction itself can start native workers. It
// retains the factory for activation and joined finite-pass replacement. It
// must not be called during an active capture.
func (h *Hunter) ConfigureCaptureProtocolPass(ctx context.Context, factory CaptureProtocolPassFactory) error {
	if factory == nil {
		return errors.New("capture protocol pass factory is required")
	}
	state := &h.captureProtocols
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.factory != nil || state.closed {
		return errors.New("capture protocol pass is already configured or closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !h.packetDestinationProductionAllowed() {
		state.factory = factory
		return nil
	}
	owner, err := h.newCaptureProtocolPass(ctx, h.PrepareRunContext(ctx), factory)
	if err != nil {
		return err
	}
	if !h.packetDestinationProductionAllowed() {
		return errors.Join(packetspool.ErrDestinationBlocked, owner.Close())
	}
	state.factory, state.current = factory, owner
	h.installCaptureProtocolPass(owner)
	if owner.Start != nil {
		owner.Start()
	}
	return nil
}

// activateCaptureProtocolPass constructs a deferred initial native owner after
// destination access permits production. Reconnects reuse an installed owner;
// only joined finite-pass replacement may construct its successor. Setup bounds
// construction, while the successful owner belongs to the Hunter run lifetime.
func (h *Hunter) activateCaptureProtocolPass(setup context.Context) error {
	state := &h.captureProtocols
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed {
		return errors.New("capture protocol pass is closed")
	}
	if err := setup.Err(); err != nil {
		return err
	}
	if state.factory == nil {
		return nil
	}
	if !h.packetDestinationProductionAllowed() {
		return packetspool.ErrDestinationBlocked
	}
	if state.current != nil {
		return nil
	}
	owner, err := h.newCaptureProtocolPass(setup, h.ctx, state.factory)
	if err != nil {
		return err
	}
	if !h.packetDestinationProductionAllowed() {
		return errors.Join(packetspool.ErrDestinationBlocked, owner.Close())
	}
	state.current = owner
	h.installCaptureProtocolPass(owner)
	if owner.Start != nil {
		owner.Start()
	}
	return nil
}
func (h *Hunter) newCaptureProtocolPass(setup, lifetime context.Context, factory CaptureProtocolPassFactory) (*CaptureProtocolPass, error) {
	if err := h.captureProtocolSetupAllowed(); err != nil {
		return nil, err
	}
	if lifetime == nil {
		return nil, errors.New("capture protocol pass requires a run lifetime")
	}
	if err := setup.Err(); err != nil {
		return nil, err
	}
	if err := lifetime.Err(); err != nil {
		return nil, err
	}
	ownerCtx, cancel := context.WithCancel(lifetime)
	unlink := context.AfterFunc(setup, cancel)
	owner, err := factory(ownerCtx, h)
	if err == nil && owner.Processor == nil {
		err = errors.New("capture protocol pass has no processor")
	}
	if err == nil {
		err = errors.Join(setup.Err(), lifetime.Err(), h.captureProtocolSetupAllowed())
	}
	if !unlink() {
		err = errors.Join(err, setup.Err())
	}
	if err != nil {
		cancel()
		if owner.Close != nil {
			err = errors.Join(err, owner.Close())
		}
		return nil, fmt.Errorf("construct capture protocol pass: %w", err)
	}
	closeOwner := owner.Close
	owner.Close = func() error {
		cancel()
		if closeOwner != nil {
			return closeOwner()
		}
		return nil
	}
	return &owner, nil
}
func (h *Hunter) hasCaptureProtocolPassFactory() bool {
	state := &h.captureProtocols
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.factory != nil && !state.closed
}

// rearmCaptureProtocolPass requires the old source, processor, forwarding
// callbacks and consumer to have joined. Publication uses the same setter as
// initial setup; the caller owns the surrounding producer/ingress boundary.
// ctx bounds setup only; the installed native owner belongs to h.ctx.
func (h *Hunter) rearmCaptureProtocolPass(ctx context.Context) error {
	state := &h.captureProtocols
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.factory == nil {
		return nil
	}
	if state.closed {
		return errors.New("capture protocol pass is closed")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !h.packetDestinationProductionAllowed() {
		return packetspool.ErrDestinationBlocked
	}
	if state.current != nil {
		old := state.current
		if old.Close != nil {
			if err := old.Close(); err != nil {
				return fmt.Errorf("close prior capture protocol pass: %w", err)
			}
		}
		state.current = nil
	}
	if !h.packetDestinationProductionAllowed() {
		return packetspool.ErrDestinationBlocked
	}
	next, err := h.newCaptureProtocolPass(ctx, h.ctx, state.factory)
	if err != nil {
		return err
	}
	if !h.packetDestinationProductionAllowed() {
		return errors.Join(packetspool.ErrDestinationBlocked, next.Close())
	}
	state.current = next
	h.installCaptureProtocolPass(next)
	if next.Start != nil {
		next.Start()
	}
	return nil
}

// CloseCaptureProtocolPass releases the current native owner after Start joins.
// Repeated cleanup does not revisit owners retired at earlier pass boundaries.
func (h *Hunter) CloseCaptureProtocolPass() error {
	state := &h.captureProtocols
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.finalized {
		return state.finalErr
	}
	state.closed = true
	owner := state.current
	if owner != nil && owner.Close != nil {
		if err := owner.Close(); err != nil {
			return err
		}
	}
	state.current = nil
	return nil
}

// finalizeCaptureProtocolPass performs the final quiescent cleanup retry before
// command/session owners retire, then caches the result without later I/O.
func (h *Hunter) finalizeCaptureProtocolPass() error {
	state := &h.captureProtocols
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.finalized {
		return state.finalErr
	}
	state.closed = true
	var initialErr error
	if owner := state.current; owner != nil && owner.Close != nil {
		initialErr = owner.Close()
		state.finalErr = initialErr
		if initialErr != nil {
			state.finalErr = owner.Close()
		}
	}
	state.finalized = true
	if state.finalErr == nil {
		state.current = nil
	}
	return errors.Join(initialErr, state.finalErr)
}

func (h *Hunter) installCaptureProtocolPass(owner *CaptureProtocolPass) {
	h.SetPacketProcessor(owner.Processor)
	if h.applicationFilter != nil {
		if receiver, ok := owner.Processor.(forwarding.ApplicationFilterReceiver); ok {
			receiver.SetApplicationFilter(h.applicationFilter)
		}
	}
}

func (h *Hunter) captureProtocolSetupAllowed() error {
	if state := h.shutdown.Load(); state != nil && state.coordinator.Stopped() {
		return huntercapture.ErrCaptureAdmissionStopped
	}
	return nil
}
