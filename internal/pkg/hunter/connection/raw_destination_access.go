//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"google.golang.org/grpc"
)

// PacketAccessAttempt captures immutable raw identity and startup intent in the
// caller. Authenticate must verify a fresh statement for this exact attempt;
// ordinary RPC errors must not be returned as an authenticated rejection reason.
// An empty reason permits Accepted. Only signed permission/authentication denial
// may return a nonempty reason. Commit callbacks run under connection ownership
// locks: they must not reenter the manager or join workers that can need it.
type PacketAccessAttempt struct {
	Authenticate func(context.Context, grpc.ClientConnInterface) (destinationaccess.Reason, error)
	Accepted     func() error
	Rejected     func(destinationaccess.Reason) error
}

var errPacketAccessRejected = errors.New("authenticated raw destination access rejected")

// A token pins the installed transport without requiring client implementations
// to be comparable. Wrapping the same ordinary stream does not replace its owner.
type packetStreamOwner struct{ marker byte }

type packetAccessOwner struct {
	generation uint64
	connection context.Context
	pass       *packetPass
	stream     *packetStreamOwner
	attempt    PacketAccessAttempt
	client     grpc.ClientConnInterface
}

func (m *Manager) preparePacketAccess(setup context.Context, client grpc.ClientConnInterface) (*packetAccessOwner, error) {
	if m.config.PreparePacketAccess == nil {
		return nil, nil
	}
	if _, bounded := setup.Deadline(); !bounded {
		return nil, errors.New("raw destination authentication requires bounded setup")
	}
	m.reconnectMu.Lock()
	defer m.reconnectMu.Unlock()
	m.packetMu.Lock()
	defer m.packetMu.Unlock()
	m.streamMu.Lock()
	defer m.streamMu.Unlock()
	owner := &packetAccessOwner{generation: m.generation.Load(), connection: m.connCtx, pass: m.packetPass, stream: m.packetStreamOwner, client: client}
	if err := m.checkPacketAccessOwner(setup, owner); err != nil {
		return nil, err
	}
	attempt, err := m.config.PreparePacketAccess(m.stream)
	if err != nil {
		return nil, fmt.Errorf("prepare raw destination access: %w", err)
	}
	if attempt.Authenticate == nil {
		return nil, errors.New("raw destination access requires authentication")
	}
	owner.attempt = attempt
	return owner, nil
}

// checkPacketAccessOwner requires reconnectMu, packetMu and streamMu, in order.
func (m *Manager) checkPacketAccessOwner(setup context.Context, owner *packetAccessOwner) error {
	if setup.Err() != nil {
		return setup.Err()
	}
	if owner == nil || owner.connection == nil || owner.connection.Err() != nil || m.connCtx != owner.connection ||
		m.generation.Load() != owner.generation || m.reconnecting || m.finalStatus.Load() != nil ||
		owner.pass == nil || owner.pass.ctx.Err() != nil || m.packetPass != owner.pass ||
		owner.stream == nil || m.packetStreamOwner != owner.stream || m.stream == nil {
		return context.Canceled
	}
	return nil
}

func (m *Manager) authenticatePacketAccess(setup context.Context, owner *packetAccessOwner) error {
	if owner == nil {
		return nil
	}
	if err := m.withPacketAccessOwner(setup, owner, nil); err != nil {
		return err
	}
	// Authentication is network work; never hold publication locks across it.
	reason, err := owner.attempt.Authenticate(setup, owner.client)
	if err != nil {
		return fmt.Errorf("authenticate raw destination access: %w", err)
	}
	if reason != "" && reason != destinationaccess.ReasonPermissionDenied && reason != destinationaccess.ReasonAuthenticationRejected {
		return errors.New("invalid authenticated raw destination rejection reason")
	}
	return m.withPacketAccessOwner(setup, owner, func() error {
		if reason != "" {
			// Release any stalled payload RPC before a durable block callback can wait
			// on its storage lock. This does not retire custody or create another Recv.
			owner.pass.cancel()
			if owner.attempt.Rejected != nil {
				return errors.Join(errPacketAccessRejected, owner.attempt.Rejected(reason))
			}
			return errPacketAccessRejected
		}
		if owner.attempt.Accepted != nil {
			return owner.attempt.Accepted()
		}
		return nil
	})
}

func (m *Manager) withPacketAccessOwner(setup context.Context, owner *packetAccessOwner, commit func() error) error {
	m.reconnectMu.Lock()
	defer m.reconnectMu.Unlock()
	m.packetMu.Lock()
	defer m.packetMu.Unlock()
	m.streamMu.Lock()
	defer m.streamMu.Unlock()
	if err := m.checkPacketAccessOwner(setup, owner); err != nil {
		return err
	}
	if commit == nil {
		return nil
	}
	return commit()
}

func (m *Manager) cancelPacketPass(pass *packetPass) {
	m.packetMu.Lock()
	defer m.packetMu.Unlock()
	if pass != nil {
		pass.cancel()
	}
}
