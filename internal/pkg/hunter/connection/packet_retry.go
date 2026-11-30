//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/packetwire"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (m *Manager) packetRegistrationRenewalError() error {
	if m.hasReadyBestEffortReplay() {
		return errors.New("best-effort replay cannot renew its registration")
	}
	if m.hadReadyRegistration.Load() && m.config.PacketPassRetryAllowed != nil && m.config.PacketPassRetryAllowed() {
		return errors.New("sealed packet retirement cannot renew its registration")
	}
	return nil
}

// markPacketPassDisconnected distinguishes payload-only recovery from losing
// the registration that owns its authority.
func (m *Manager) markPacketPassDisconnected(pass *packetPass, generation uint64) {
	if generation != m.generation.Load() || !m.currentPacketPass(pass) {
		return
	}
	if m.setupFenced() {
		// Drain forbids replacement, but a real failure of the accepted lane
		// must still retire that exact generation and its authority connection.
		m.markSourceGenerationDisconnected(generation)
		return
	}
	replay := m.hasReadyBestEffortReplay()
	if pass == nil || !replay && (m.config.PacketPassRetryAllowed == nil || !m.config.PacketPassRetryAllowed()) {
		m.markSourceGenerationDisconnected(generation)
		return
	}
	pass.retry.Do(func() {
		m.cancelPacketPass(pass)
		m.launchSourceWorker(func() {
			if err := m.retryPacketPass(pass, generation, replay); err != nil && m.sourceContext().Err() == nil {
				if m.setupFenced() {
					m.markSourceGenerationDisconnected(generation)
				} else {
					m.publishTerminal(fmt.Errorf("recover packet payload transport: %w", err))
				}
			}
		})
	})
}

func (m *Manager) retryPacketPass(previous *packetPass, generation uint64, replay bool) error {
	lifetime := m.sourceContext()
	timeout := m.config.PacketPassRetryTimeout
	if timeout <= 0 {
		return errors.New("packet payload recovery requires a configured operation timeout")
	}
	ctx, cancel := context.WithTimeout(lifetime, timeout)
	defer cancel()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for !m.packetOperationMu.TryLock() {
		if m.setupFenced() {
			return ErrConnectionDraining
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	defer m.packetOperationMu.Unlock()
	ctx, finishSetup, err := m.replacementOperation(ctx)
	if err != nil {
		return err
	}
	defer finishSetup()
	if m.packetPassSnapshot() != previous {
		return nil
	}
	if generation != m.generation.Load() {
		return errors.New("packet payload registration changed")
	}
	old := m.GetForwardingManager()
	joined := make(chan struct{})
	go func() {
		if old != nil {
			old.Wait()
		}
		previous.workers.Wait()
		close(joined)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-joined:
	}
	m.retirePacketPass(previous)
	// Cancel and join outside the policy gate: callbacks can pin their current
	// forwarding owner. The gate protects only closing/installing owner pointers.
	if err := m.lockPacketRetryPolicy(ctx); err != nil {
		return err
	}
	var closeErr error
	if old != nil {
		closeErr = old.Close()
	}
	m.forwardingPolicyMu.Unlock()
	if closeErr != nil {
		return closeErr
	}
	var replayIdentity *packetwire.BestEffortReplayIdentity
	if replay {
		m.packetMu.Lock()
		stream, ok := previous.stream.(*bestEffortReplayStream)
		m.packetMu.Unlock()
		if !ok || old == nil {
			return errors.New("best-effort replay lost its prior payload owner")
		}
		if err := old.ReplayDeliveryError(); err != nil {
			return err
		}
		if err := stream.replayRetryError(); err != nil {
			return err
		}
		// Retry keeps the exact identity chosen by the original stream. The
		// capture callback is sampled only when explicitly starting a pass.
		identity := stream.identity
		replayIdentity = &identity
	}
	for {
		if m.setupFenced() {
			return ErrConnectionDraining
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if generation != m.generation.Load() || !replay && !m.config.PacketPassRetryAllowed() {
			return errors.New("packet payload owner changed")
		}
		if err := m.lockPacketRetryPolicy(ctx); err != nil {
			return err
		}
		_, err := m.installPacketPassForIdentity(ctx, replay, replayIdentity)
		m.forwardingPolicyMu.Unlock()
		if err == nil {
			return nil
		}
		// Cancel and join any refused successor before another attempt on the
		// same registration and exact capture or spool identity.
		if closeErr := m.closeFailedPacketPass(old); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		// A readiness refusal is not a destination failover or permission to renew
		// registration. Retry transport failures only; all other failures are visible.
		if !retryablePacketTransport(err) && !(replay && status.Code(err) == codes.Aborted) {
			return err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func retryablePacketTransport(err error) bool {
	return errors.Is(err, io.EOF) || status.Code(err) == codes.Unavailable || status.Code(err) == codes.DeadlineExceeded
}

func (m *Manager) lockPacketRetryPolicy(ctx context.Context) error {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if m.setupFenced() {
			return ErrConnectionDraining
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.forwardingPolicyMu.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// closeFailedPacketPass requires packetOperationMu, with forwardingPolicyMu
// released so a successor callback can finish pinning its canceled owner.
func (m *Manager) closeFailedPacketPass(previous *forwarding.Manager) error {
	attempted := m.packetPassSnapshot()
	if attempted != nil {
		m.cancelPacketPass(attempted)
		attempted.workers.Wait()
	}
	if candidate := m.GetForwardingManager(); candidate != nil && candidate != previous {
		candidate.Wait()
		m.retirePacketPass(attempted)
		return candidate.Close()
	}
	// A failed readiness/setup attempt owns no sender. Its synchronous setup
	// call has returned and canceled pass workers have joined above.
	m.retirePacketPass(attempted)
	if attempted != nil && attempted.stream != nil {
		return attempted.stream.CloseSend()
	}
	return nil
}
