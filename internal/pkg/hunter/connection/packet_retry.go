//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// markPacketPassDisconnected distinguishes payload failure after a durable seal
// from registration failure. A sealed identity must never renew its authority in
// order to retry a retirement request whose confirmation may have been lost.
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
	if pass == nil || m.config.PacketPassRetryAllowed == nil || !m.config.PacketPassRetryAllowed() {
		m.markSourceGenerationDisconnected(generation)
		return
	}
	pass.retry.Do(func() {
		m.cancelPacketPass(pass)
		m.launchSourceWorker(func() {
			if err := m.retryRetiringPacketPass(pass, generation); err != nil && m.sourceContext().Err() == nil {
				if m.setupFenced() {
					m.markSourceGenerationDisconnected(generation)
				} else {
					m.publishTerminal(fmt.Errorf("recover retiring packet transport: %w", err))
				}
			}
		})
	})
}

func (m *Manager) retryRetiringPacketPass(previous *packetPass, generation uint64) error {
	lifetime := m.sourceContext()
	timeout := m.config.PacketPassRetryTimeout
	if timeout <= 0 {
		return errors.New("packet retirement recovery requires a configured operation timeout")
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
		return errors.New("packet retirement registration changed")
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
	for {
		if m.setupFenced() {
			return ErrConnectionDraining
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if generation != m.generation.Load() || !m.config.PacketPassRetryAllowed() {
			return errors.New("sealed packet retirement owner changed")
		}
		if err := m.lockPacketRetryPolicy(ctx); err != nil {
			return err
		}
		_, err := m.installPacketPass(ctx, false)
		m.forwardingPolicyMu.Unlock()
		if err == nil {
			return nil
		}
		// Setup failure owns no admitted producer. Cancel and join any partial
		// successor before retrying on the same registration and exact spool identity.
		if closeErr := m.closeFailedPacketPass(old); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		// A readiness refusal is not a destination failover or permission to renew
		// registration. Retry transport failures only; all other failures are visible.
		if !retryablePacketTransport(err) {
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
