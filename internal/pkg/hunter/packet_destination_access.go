//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// The recovered spool owns destination state. Startup may capture exactly one
// explicit enable target; reconnects, epoch changes and later blocks cannot renew
// that intent. denied closes production locally even if block publication fails.
type hunterPacketDestinationAccess struct {
	spool           *packetspool.Spool
	startupIdentity packetspool.Identity
	enableTarget    *destinationaccess.State
	denied          atomic.Bool
}

func (h *Hunter) initializePacketDestinationAccess(spool *packetspool.Spool) error {
	if spool == nil || h.packetDestinationAccess != nil {
		return errors.New("hunter packet destination owner is unavailable or already initialized")
	}
	intent := h.config.PacketDestinationAccess
	if err := intent.Validate(); err != nil {
		return err
	}
	identity := spool.Identity()
	if err := spool.CheckIdentity(identity); err != nil {
		return err
	}
	if intent.Explicit && intent.EffectiveMode() == destinationaccess.Blocked {
		if err := packetAccessPublicationError(spool.BlockDestinationForIdentity(identity, destinationaccess.ReasonOperatorBlock)); err != nil {
			return fmt.Errorf("block hunter packet destination: %w", err)
		}
	}
	owner := &hunterPacketDestinationAccess{spool: spool, startupIdentity: identity}
	state := spool.Status()
	if state.Identity != identity {
		return packetspool.ErrIdentity
	}
	if intent.Explicit && intent.EffectiveMode() == destinationaccess.Enabled && state.DestinationAccess.Mode == destinationaccess.Blocked && !state.DestinationAccessPending {
		target := state.DestinationAccess
		owner.enableTarget = &target
	}
	h.packetDestinationAccess = owner
	return nil
}

// preparePacketAccess is called while the connection owner pins the exact raw
// stream. Authentication and its callbacks retain private identity and verifier
// snapshots; no readiness receipt is accepted as fresh destination proof.
func (h *Hunter) preparePacketAccess(stream data.DataService_StreamPacketsClient) (connection.PacketAccessAttempt, error) {
	owner := h.packetDestinationAccess
	if owner == nil || owner.spool == nil || h.packetReceiptVerifier == nil {
		return connection.PacketAccessAttempt{}, errors.New("hunter packet destination owner is unavailable")
	}
	raw, ok := stream.(interface {
		DestinationAuthenticationIdentity() *data.RawPacketIdentity
	})
	if !ok {
		return connection.PacketAccessAttempt{}, errors.New("raw destination authentication requires retained stream identity")
	}
	identity := raw.DestinationAuthenticationIdentity()
	if packetreceipt.ValidIdentity(identity) != nil {
		return connection.PacketAccessAttempt{}, packetspool.ErrIdentity
	}
	identity = proto.Clone(identity).(*data.RawPacketIdentity)
	id := owner.spool.Identity()
	if !proto.Equal(identity, &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}) {
		return connection.PacketAccessAttempt{}, packetspool.ErrIdentity
	}
	if err := owner.spool.CheckIdentity(id); err != nil {
		return connection.PacketAccessAttempt{}, err
	}
	verifier := h.packetReceiptVerifier
	expected := owner.spool.Status().DestinationAccess
	attemptingEnable := owner.enableTarget != nil && id == owner.startupIdentity && expected.Mode == destinationaccess.Blocked
	var proof atomic.Pointer[packetforwarding.DestinationAuthentication]
	var compatible atomic.Bool
	return connection.PacketAccessAttempt{
		Authenticate: func(ctx context.Context, conn grpc.ClientConnInterface) (destinationaccess.Reason, error) {
			proof.Store(nil)
			compatible.Store(false)
			if err := owner.spool.CheckIdentity(id); err != nil {
				return "", err
			}
			if conn == nil {
				return "", errors.New("raw destination authentication requires a connection")
			}
			verified, err := packetforwarding.RequestDestinationAuthentication(ctx, data.NewReliablePacketServiceClient(conn), identity, verifier)
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if err != nil {
				if !attemptingEnable && status.Code(err) == codes.Unimplemented {
					compatible.Store(true)
					return "", nil
				}
				return "", err
			}
			if !verified.MatchesIdentity(identity) {
				return "", packetspool.ErrIdentity
			}
			proof.Store(verified)
			if verified.Granted() {
				return "", nil
			}
			if reason, rejected := verified.RejectionReason(); rejected {
				return reason, nil
			}
			return "", errors.New("raw destination authentication supplied no decision")
		},
		Accepted: func() error {
			if err := owner.spool.CheckIdentity(id); err != nil {
				return err
			}
			verified := proof.Load()
			if verified == nil || !verified.Granted() || !verified.MatchesIdentity(identity) {
				if compatible.Load() && !attemptingEnable {
					return nil
				}
				return errors.New("fresh raw destination grant is unavailable")
			}
			if owner.enableTarget == nil || id != owner.startupIdentity || expected != *owner.enableTarget {
				return nil
			}
			if err := h.guardShutdownPolicy(); err != nil {
				return err
			}
			err := owner.spool.EnableDestinationAfterAuthentication(id, expected)
			if errors.Is(err, destinationaccess.ErrStateChanged) {
				// A later block or an already consumed target cannot renew startup intent.
				return owner.spool.CheckIdentity(id)
			}
			return h.packetAccessPublication(err)
		},
		Rejected: func(reason destinationaccess.Reason) error {
			verified := proof.Load()
			if verified == nil || !verified.MatchesIdentity(identity) {
				return errors.New("fresh raw destination rejection is unavailable")
			}
			confirmed, rejected := verified.RejectionReason()
			if !rejected || confirmed != reason {
				return errors.New("raw destination rejection decision mismatch")
			}
			return h.packetAccessPublication(owner.spool.BlockDestinationForIdentityWithAdmission(id, reason, h.closePacketDestinationProduction))
		},
	}, nil
}

func (h *Hunter) packetAccessPublication(err error) error {
	err = packetAccessPublicationError(err)
	if err != nil && !errors.Is(err, packetspool.ErrIdentity) && !errors.Is(err, destinationaccess.ErrStateChanged) {
		h.failTerminal(fmt.Errorf("publish hunter packet destination access: %w", err))
	}
	return err
}

func (h *Hunter) closePacketDestinationProduction() {
	if owner := h.packetDestinationAccess; owner != nil {
		owner.denied.Store(true)
	}
	if h.captureManager != nil {
		h.captureManager.RequestStop()
	}
}

func (h *Hunter) packetDestinationProductionAllowed() bool {
	return h.packetDestinationProductionDecision() == packetProductionAllowed
}

type packetProductionDecision uint8

const (
	packetProductionAllowed packetProductionDecision = iota
	packetProductionUnavailable
	packetProductionShutdown
	packetProductionDestinationRefused
)

// Inspect the existing gates once. Calling the same gate again to classify a
// refusal could observe a different destination or shutdown state.
func (h *Hunter) packetDestinationProductionDecision() packetProductionDecision {
	if !h.shutdownPublicationAllowed() {
		return packetProductionShutdown
	}
	owner := h.packetDestinationAccess
	spool := h.packetSpool
	if owner != nil {
		spool = owner.spool
	}
	if spool == nil {
		return packetProductionAllowed
	}
	state := spool.Status()
	decision := h.packetDestinationStateDecision(state)
	if decision == packetProductionUnavailable {
		err := packetspool.ErrClosed
		if state.DurabilityUncertain {
			err = packetspool.ErrUncertain
		}
		h.failTerminal(fmt.Errorf("hunter packet destination production: %w", err))
	}
	return decision
}

// Status observation must not latch faults or mutate custody.
func (h *Hunter) packetDestinationStateAllowed(state packetspool.Status) bool {
	return h.packetDestinationStateDecision(state) == packetProductionAllowed
}

func (h *Hunter) packetDestinationStateDecision(state packetspool.Status) packetProductionDecision {
	if state.Closed || state.DurabilityUncertain {
		return packetProductionUnavailable
	}
	owner := h.packetDestinationAccess
	if owner != nil && owner.denied.Load() || state.DestinationAccess.Mode == destinationaccess.Blocked || state.DestinationAccessPending {
		return packetProductionDestinationRefused
	}
	return packetProductionAllowed
}

func packetAccessPublicationError(err error) error {
	if packetDestinationCleanupOnly(err) {
		logger.Warn("Hunter packet destination cleanup pending after committed mutation", "error", err)
		return nil
	}
	return err
}
