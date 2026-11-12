//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
)

// packetPass owns only payload work. Registration, heartbeat, policy and media
// subscriptions retain the source generation's original authority and deadlines.
type packetPass struct {
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

func (m *Manager) packetContext() context.Context {
	m.packetMu.Lock()
	defer m.packetMu.Unlock()
	if m.packetPass == nil {
		ctx, cancel := context.WithCancel(m.sourceContext())
		m.packetPass = &packetPass{ctx: ctx, cancel: cancel}
	}
	return m.packetPass.ctx
}
func (m *Manager) packetPassSnapshot() *packetPass {
	m.packetMu.Lock()
	defer m.packetMu.Unlock()
	return m.packetPass
}
func (m *Manager) launchPacketWorker(run func()) bool {
	pass := m.packetPassSnapshot()
	if pass == nil {
		return m.launchSourceWorker(run)
	}
	pass.workers.Add(1)
	if !m.launchSourceWorker(func() { defer pass.workers.Done(); run() }) {
		pass.workers.Done()
		return false
	}
	return true
}
func (m *Manager) currentPacketPass(pass *packetPass) bool {
	return pass == nil || m.packetPassSnapshot() == pass && pass.ctx.Err() == nil
}

// ReplacePacketPass replaces payload transport after one finite capture pass on
// the same authenticated registration. Settle must join capture/protocol work,
// seal the producer and verify all prior custody while its transport stays live.
// Rotate runs only after the old sender and control receiver have joined. It
// changes capture identity, never authorization. Callbacks must honor ctx.
// Capture for the next pass may start only after this method returns successfully.
// Any failure after settlement starts is terminal: retrying registration could
// otherwise refresh authority or reuse a partially rotated custody identity.
func (m *Manager) ReplacePacketPass(ctx context.Context, settle func(context.Context, *forwarding.Manager) error, rotate func(context.Context) error) (next *forwarding.Manager, err error) {
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("finite packet replacement requires a bounded context")
	}
	if settle == nil || rotate == nil {
		return nil, errors.New("finite packet replacement requires settlement and rotation callbacks")
	}
	m.sourceMu.Lock()
	if m.sourceQuiescing || m.finalStatus.Load() != nil || m.sourceGeneration == nil || m.sourceGeneration.Err() != nil {
		m.sourceMu.Unlock()
		return nil, errors.New("packet source generation is retiring")
	}
	m.sourceWg.Add(1)
	m.sourceMu.Unlock()
	defer m.sourceWg.Done()
	if err = m.lockPacketReplacement(ctx); err != nil {
		return nil, err
	}
	defer m.packetOperationMu.Unlock()
	defer m.forwardingPolicyMu.Unlock()
	old := m.GetForwardingManager()
	pass := m.packetPassSnapshot()
	if old == nil || pass == nil || pass.ctx.Err() != nil || m.finalStatus.Load() != nil {
		return nil, errors.New("finite packet generation is not available")
	}
	m.statusMu.RLock()
	connected := m.status.State == "connected"
	m.statusMu.RUnlock()
	if !connected {
		return nil, errors.New("finite packet registration is not ready")
	}
	defer func() {
		if err != nil {
			m.publishTerminal(fmt.Errorf("replace finite packet pass: %w", err))
		}
	}()
	if err = settle(ctx, old); err != nil {
		return nil, fmt.Errorf("settle prior packet pass: %w", err)
	}
	if err = old.FreezeFinitePass(ctx); err != nil {
		return nil, err
	}
	pass.cancel()
	joined := make(chan struct{})
	go func() { old.Wait(); pass.workers.Wait(); close(joined) }()
	select {
	case <-joined:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err = old.Close(); err != nil {
		return nil, fmt.Errorf("close prior packet pass: %w", err)
	}
	if m.config.CaptureAuthorityAllowed != nil && !m.config.CaptureAuthorityAllowed(time.Now()) {
		return nil, errors.New("capture authority expired before packet rotation")
	}
	if err = rotate(ctx); err != nil {
		return nil, fmt.Errorf("rotate packet capture identity: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	sourceCtx := m.sourceContext()
	if sourceCtx.Err() != nil {
		return nil, sourceCtx.Err()
	}
	nextCtx, cancel := context.WithCancel(sourceCtx)
	nextPass := &packetPass{ctx: nextCtx, cancel: cancel}
	m.packetMu.Lock()
	m.packetPass = nextPass
	m.packetMu.Unlock()
	// Cancellation of the operation interrupts ingress setup without giving its
	// deadline ownership of the successfully installed pass lifetime.
	unlink := context.AfterFunc(ctx, cancel)
	defer unlink()
	if err = m.startStreamingWithSetup(ctx); err != nil {
		cancel()
		return nil, err
	}
	next, err = m.createForwardingManager(nextCtx, m.GetStream())
	if err != nil {
		cancel()
		if next != nil {
			next.Wait()
			err = errors.Join(err, next.Close())
		}
		return nil, err
	}
	generation := m.generation.Load()
	next.SetDisconnectCallback(func() {
		if m.currentPacketPass(nextPass) {
			m.markSourceGenerationDisconnected(generation)
		}
	})
	if m.firstControl != nil {
		next.HandleFlowControl(m.firstControl)
	}
	m.firstControl = nil
	m.clientsMu.Lock()
	m.forwardingManager = next
	m.clientsMu.Unlock()
	if !m.launchPacketWorker(func() { var worker sync.WaitGroup; worker.Add(1); next.ForwardPackets(&worker) }) || !m.launchPacketWorker(m.handleStreamControl) {
		cancel()
		return nil, errors.New("packet generation retired during replacement")
	}
	if err = ctx.Err(); err != nil {
		cancel()
		return nil, err
	}
	if m.config.CaptureAuthorityAllowed != nil && !m.config.CaptureAuthorityAllowed(time.Now()) {
		cancel()
		return nil, errors.New("capture authority expired before packet admission")
	}
	if !unlink() {
		cancel()
		return nil, ctx.Err()
	}
	next.ReleaseAdmission()
	return next, nil
}

// Existing policy callers use an ordinary mutex. Polling TryLock keeps this
// bounded operation cancellable without leaving a goroutine that might acquire
// and mutate the generation after its caller has already returned.
func (m *Manager) lockPacketReplacement(ctx context.Context) error {
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.packetOperationMu.TryLock() {
			if m.forwardingPolicyMu.TryLock() {
				return nil
			}
			m.packetOperationMu.Unlock()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
