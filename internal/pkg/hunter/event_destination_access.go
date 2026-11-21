//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// This owner is installed before connection workers or event analysis start.
// The spool survives producer replacement; the enable target never renews.
type hunterEventDestinationAccess struct {
	spool        *eventspool.Spool
	enableTarget *destinationaccess.State
}

func (h *Hunter) initializeEventDestinationAccess(spool *eventspool.Spool) error {
	if h.eventDestinationAccess != nil {
		return errors.New("hunter event destination access is already initialized")
	}
	intent := h.config.EventDestinationAccess
	if intent.Explicit && intent.EffectiveMode() == destinationaccess.Blocked {
		if err := eventAccessPublicationError(spool.BlockDestination(destinationaccess.ReasonOperatorBlock)); err != nil {
			return fmt.Errorf("block hunter event destination: %w", err)
		}
	}
	owner := &hunterEventDestinationAccess{spool: spool}
	status := spool.Status()
	if intent.Explicit && intent.EffectiveMode() == destinationaccess.Enabled && status.DestinationAccess.Mode == destinationaccess.Blocked && !status.DestinationAccessPending {
		target := status.DestinationAccess
		owner.enableTarget = &target
	}
	h.eventDestinationAccess = owner
	return nil
}

// prepareEventAccess never acquires eventMu: policy replay may hold that lock
// while committing connection setup. Each callback uses the storage policy CAS
// in addition to the connection manager's generation and forwarder pin.
func (h *Hunter) prepareEventAccess(client *eventforwarding.Client) (connection.EventAccessAttempt, error) {
	owner := h.eventDestinationAccess
	if owner == nil || owner.spool == nil || client == nil {
		return connection.EventAccessAttempt{}, errors.New("hunter event destination owner is unavailable")
	}
	if client.Destination() != h.config.EventDestination {
		return connection.EventAccessAttempt{}, eventspool.ErrDestinationBinding
	}
	if h.config.EventDestination.DestinationID == "" {
		return connection.EventAccessAttempt{}, nil
	}
	policy, present := client.SessionPolicySnapshot()
	if !present {
		return connection.EventAccessAttempt{}, destinationaccess.ErrStateChanged
	}
	if policy.Version != 2 || policy.DestinationID != h.config.EventDestination.DestinationID || policy.AuthoritySPKIFingerprint != h.config.EventDestination.AuthoritySPKIFingerprint {
		return connection.EventAccessAttempt{}, eventspool.ErrDestinationBinding
	}
	if err := eventAccessPolicyCurrent(owner.spool, policy); err != nil {
		return connection.EventAccessAttempt{}, err
	}
	expected := owner.spool.Status().DestinationAccess
	return connection.EventAccessAttempt{
		Accepted: func() error {
			if err := eventAccessPolicyCurrent(owner.spool, policy); err != nil {
				return err
			}
			if owner.enableTarget == nil || *owner.enableTarget != expected {
				return nil
			}
			if err := h.guardShutdownPolicy(); err != nil {
				return err
			}
			err := owner.spool.EnableDestinationAfterAuthentication(policy, expected)
			if errors.Is(err, destinationaccess.ErrStateChanged) {
				// A new block or another successful callback cannot renew intent.
				// A different producer must still refuse this old stream's setup.
				return eventAccessPolicyCurrent(owner.spool, policy)
			}
			return eventAccessPublicationError(err)
		},
		Rejected: func(reason destinationaccess.Reason) error {
			return eventAccessPublicationError(owner.spool.BlockDestinationForPolicy(policy, reason))
		},
	}, nil
}

func eventAccessPolicyCurrent(spool *eventspool.Spool, expected eventspool.SessionPolicy) error {
	return spool.CheckSessionPolicy(expected)
}

func eventAccessStorageError(status eventspool.Status) error {
	switch {
	case status.Closed:
		return eventspool.ErrClosed
	case status.DurabilityUncertain:
		return eventspool.ErrDurabilityUncertain
	case status.CheckpointRequired:
		return eventspool.ErrCheckpointRequired
	default:
		return nil
	}
}

func eventAccessPublicationError(err error) error {
	if eventAccessCleanupOnly(err) {
		logger.Warn("Hunter event destination cleanup pending after committed mutation", "error", err)
		return nil
	}
	return err
}

func eventAccessCleanupOnly(err error) bool {
	if err == nil || errors.Is(err, eventspool.ErrDurabilityUncertain) || errors.Is(err, eventspool.ErrCheckpointRequired) || securestore.OutcomeOf(err) == securestore.Uncertain {
		return false
	}
	if _, ok := err.(*eventspool.CleanupError); ok {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !eventAccessCleanupOnly(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return eventAccessCleanupOnly(wrapped.Unwrap())
	}
	return false
}

// The returned stop function joins before closeEventsWithFinalStatus closes the
// runtime, dispatcher and spool. No accepted stream or new event is required.
func (h *Hunter) startEventDestinationMaintenance() func() {
	owner := h.eventDestinationAccess
	if owner == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(h.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if ctx.Err() != nil {
				return
			}
			status := owner.spool.Status()
			err := eventAccessStorageError(status)
			if err == nil && (status.DestinationAccess.Mode == destinationaccess.Blocked || status.DestinationAccessPending) {
				err = owner.spool.MaintainRetention()
			}
			if err = eventAccessPublicationError(err); err != nil {
				h.failTerminal(fmt.Errorf("maintain blocked hunter event custody: %w", err))
				return
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (h *Hunter) eventDestinationProductionAllowed() bool {
	if !h.shutdownPublicationAllowed() {
		return false
	}
	owner := h.eventDestinationAccess
	if owner == nil {
		return true
	}
	status := owner.spool.Status()
	if err := eventAccessStorageError(status); err != nil {
		h.failTerminal(fmt.Errorf("hunter event destination production: %w", err))
		return false
	}
	return status.DestinationAccess.Mode != destinationaccess.Blocked && !status.DestinationAccessPending
}
