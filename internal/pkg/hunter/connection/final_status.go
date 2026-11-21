//go:build hunter || all

package connection

import "context"

// finalStatusOwner is frozen without entering source, policy, or spool locks.
// A lane absent at the boundary is deliberately never replaced by a later one.
type finalStatusOwner struct {
	generation uint64
	lane       *heartbeatLane
}

// FreezeForFinalStatus prevents successor setup and pins the currently installed
// heartbeat owner. It is safe under source-owner locks: only atomics are used.
func (m *Manager) FreezeForFinalStatus() {
	if m.finalStatus.Load() != nil {
		return
	}
	generation := m.generation.Load()
	lane := m.activeHeartbeat.Load()
	if lane != nil && lane.generation != generation {
		lane = nil
	}
	m.finalStatus.CompareAndSwap(nil, &finalStatusOwner{generation: generation, lane: lane})
}

// PublishFinalHeartbeat uses only the owner present at FreezeForFinalStatus.
// Missing readiness or retirement is an immediate failure, never a reconnect.
// The caller supplies the complete deadline, including sender cancellation/join.
func (m *Manager) PublishFinalHeartbeat(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	owner := m.finalStatus.Load()
	if owner == nil || owner.lane == nil || owner.generation != m.generation.Load() {
		return ErrHeartbeatUnavailable
	}
	return publishHeartbeatOnLane(ctx, owner.lane)
}

func (m *Manager) sourceContext() context.Context {
	m.sourceMu.Lock()
	defer m.sourceMu.Unlock()
	if m.sourceGeneration != nil {
		return m.sourceGeneration
	}
	return m.connCtx
}

// beginSourceSetup installs a sentinel before any generation work can launch.
// Closing the launch gate serializes all Add operations against final Wait.
func (m *Manager) beginSourceSetup() bool {
	m.sourceMu.Lock()
	defer m.sourceMu.Unlock()
	if m.sourceQuiescing || m.setupFenced() {
		return false
	}
	m.sourceGeneration, m.sourceCancel = context.WithCancel(m.connCtx)
	sourceCancel, connectionCancel := m.sourceCancel, m.connCancel
	owner, err := m.admitConnectionSetup(func() {
		sourceCancel()
		if connectionCancel != nil {
			connectionCancel()
		}
	})
	if err != nil {
		return false
	}
	m.sourceSetupOwner = owner
	if m.sourceCtx != nil {
		m.sourceUnlink = context.AfterFunc(m.sourceCtx, m.sourceCancel)
		if m.sourceCtx.Err() != nil {
			m.sourceCancel()
		}
	}
	m.sourceSetupActive = true
	m.sourceWg.Add(1)
	return true
}
func (m *Manager) finishSourceSetup() bool {
	m.sourceMu.Lock()
	defer m.sourceMu.Unlock()
	if m.sourceSetupActive {
		committed := m.finishConnectionSetup(m.sourceSetupOwner)
		m.sourceSetupOwner = nil
		m.sourceSetupActive = false
		m.sourceWg.Done()
		return committed
	}
	return false
}
func (m *Manager) launchSourceWorker(run func()) bool {
	m.sourceMu.Lock()
	defer m.sourceMu.Unlock()
	if m.sourceQuiescing || m.setupFenced() {
		return false
	}
	m.sourceWg.Add(1)
	go func() { defer m.sourceWg.Done(); run() }()
	return true
}

// QuiesceSourceWorkers cancels and joins policy, media and payload workers while
// leaving the heartbeat stream and management transport available. A canceled
// wait is not evidence of a join; callers must retire/join control before closing
// resources in that case. Repeated calls cannot admit new source work.
func (m *Manager) QuiesceSourceWorkers(ctx context.Context) error {
	m.sourceMu.Lock()
	m.sourceQuiescing = true
	if m.sourceCancel != nil {
		m.sourceCancel()
	}
	if m.sourceUnlink != nil {
		m.sourceUnlink()
	}
	if m.sourceJoined == nil {
		m.sourceJoined = make(chan struct{})
		joined := m.sourceJoined
		go func() {
			m.sourceWg.Wait()
			if forwarder := m.GetForwardingManager(); forwarder != nil {
				forwarder.Wait()
			}
			close(joined)
		}()
	}
	done := m.sourceJoined
	m.sourceMu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Source cancellation is local completion, not heartbeat transport failure.
// Genuine heartbeat failure uses markGenerationDisconnected directly.
func (m *Manager) markSourceGenerationDisconnected(generation uint64) {
	if ctx := m.sourceContext(); ctx != nil && ctx.Err() != nil {
		return
	}
	m.markGenerationDisconnected(generation)
}
