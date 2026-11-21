//go:build hunter || all

package connection

import (
	"context"
	"errors"
)

var ErrConnectionDraining = errors.New("connection owner is draining")

// connectionSetupOwner identifies only uncommitted setup/mutation work. An
// accepted source removes its owner without canceling its original lifetime.
type connectionSetupOwner struct{ cancel context.CancelFunc }

var fencedConnectionSetup = &connectionSetupOwner{}

// BeginDrain prevents new setup, replacement and retry admission and pins the
// existing heartbeat lane. It never takes an owner lock or joins a worker.
// An in-progress, uncommitted setup is canceled; accepted payload, policy/media
// subscriptions and control owners retain their existing contexts and authority.
// QuiesceSourceWorkers and Stop remain the later cancellation/join boundary.
func (m *Manager) BeginDrain() {
	owner := m.setupOwner.Swap(fencedConnectionSetup)
	m.FreezeForFinalStatus()
	if owner != nil && owner != fencedConnectionSetup {
		owner.cancel()
	}
}

func (m *Manager) setupFenced() bool {
	return m.setupOwner.Load() == fencedConnectionSetup || m.finalStatus.Load() != nil
}

func (m *Manager) admitConnectionSetup(cancel context.CancelFunc) (*connectionSetupOwner, error) {
	owner := &connectionSetupOwner{cancel: cancel}
	if m.setupFenced() || !m.setupOwner.CompareAndSwap(nil, owner) {
		cancel()
		return nil, ErrConnectionDraining
	}
	// FreezeForFinalStatus also serves terminal-fault callers that do not enter
	// BeginDrain. Such a freeze must not admit fresh setup through this slot.
	if m.finalStatus.Load() != nil {
		m.setupOwner.CompareAndSwap(owner, nil)
		cancel()
		return nil, ErrConnectionDraining
	}
	return owner, nil
}

func (m *Manager) finishConnectionSetup(owner *connectionSetupOwner) bool {
	return owner != nil && m.setupOwner.CompareAndSwap(owner, nil)
}

// replacementOperation is called under the existing exclusive payload mutation
// gate, after any read-only settlement. Drain cancels this operation's setup
// context without canceling an independently accepted source lifetime.
func (m *Manager) replacementOperation(parent context.Context) (context.Context, func(), error) {
	ctx, cancel := context.WithCancel(parent)
	owner, err := m.admitConnectionSetup(cancel)
	if err != nil {
		return nil, nil, err
	}
	return ctx, func() { m.finishConnectionSetup(owner); cancel() }, nil
}
