package packetspool

import (
	data "github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
)

// destinationAccess is called with mu held. Legacy checkpoints start enabled;
// once recorded, the extension remains present across enable and epoch changes.
func (s *Spool) destinationAccess() destinationaccess.State {
	if s.state.DestinationAccess == nil {
		return destinationaccess.Default()
	}
	return *s.state.DestinationAccess
}

// BlockDestination preserves all packet custody. Callers must stop production
// when this publication fails; uncertain writes require reopening the store.
func (s *Spool) BlockDestination(reason destinationaccess.Reason) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blockDestination(reason)
}

// BlockDestinationForIdentity applies a rejection only to the complete producer
// identity that observed it. A stale callback never latches or publishes a block
// against the replacement capture epoch, even when its store has since faulted.
func (s *Spool) BlockDestinationForIdentity(expected Identity, reason destinationaccess.Reason) error {
	return s.BlockDestinationForIdentityWithAdmission(expected, reason, nil)
}

// BlockDestinationForIdentityWithAdmission stops local production for a valid
// same-owner rejection before attempting durable publication. stop must return
// promptly without reentering the spool or joining workers. It also runs when
// the same owner's storage is closed or uncertain; a stale owner never runs it.
func (s *Spool) BlockDestinationForIdentityWithAdmission(expected Identity, reason destinationaccess.Reason, stop func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Identity != expected {
		return ErrIdentity
	}
	if err := reason.Validate(); err != nil {
		return err
	}
	if stop != nil {
		stop()
	}
	return s.blockDestination(reason)
}

// CheckIdentity checks a connection attempt's complete retained owner before
// reporting storage availability. Blocked access still permits authentication,
// custody settlement and retention maintenance.
func (s *Spool) CheckIdentity(expected Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Identity != expected {
		return ErrIdentity
	}
	return s.available()
}

func (s *Spool) blockDestination(reason destinationaccess.Reason) error {
	if err := s.available(); err != nil {
		return err
	}
	if err := reason.Validate(); err != nil {
		return err
	}
	s.destinationBlockRequested, s.destinationBlockUncommitted = true, true
	access, err := s.destinationAccess().Block(reason)
	if err != nil {
		return err
	}
	next := cloneState(s.state)
	next.DestinationAccess = &access
	err = s.commitMetadata(next, "block packet spool destination")
	if s.state.DestinationAccess != nil && *s.state.DestinationAccess == access {
		s.destinationBlockUncommitted = false
	}
	return err
}

// MaintainRetention expires retained packets without admitting payload. Existing
// exact loss coverage and its checkpoint commit precede physical record removal;
// cleanup and configured loss capacity retain their normal publication outcomes.
func (s *Spool) MaintainRetention() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	return s.prune()
}

// EnableDestinationAfterAuthentication requires the caller to authenticate
// current credentials against this same logical destination and receipt scope.
// Full identity and generation checks prevent a stale connection from enabling
// a replacement producer or clearing a later block.
func (s *Spool) EnableDestinationAfterAuthentication(id Identity, expected destinationaccess.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != s.state.Identity {
		return ErrIdentity
	}
	if err := s.retirementAvailable(); err != nil {
		return err
	}
	if s.destinationBlockUncommitted {
		return destinationaccess.ErrStateChanged
	}
	access, err := s.destinationAccess().EnableAfterAuthentication(expected)
	if err != nil {
		return err
	}
	next := cloneState(s.state)
	next.DestinationAccess = &access
	err = s.commitMetadata(next, "enable packet spool destination")
	if s.state.DestinationAccess != nil && *s.state.DestinationAccess == access {
		s.destinationBlockRequested = false
	}
	return err
}

// AuthorizePayload checks the current owner and access gate immediately before
// payload handoff. It does not gate authenticated receipts or loss accounting.
func (s *Spool) AuthorizePayload(id *data.RawPacketIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == nil {
		return ErrIdentity
	}
	return s.authorizePayload(id)
}

func (s *Spool) authorizePayload(id *data.RawPacketIdentity) error {
	if err := s.available(); err != nil {
		return err
	}
	if id != nil {
		current := s.state.Identity
		if id.SourceId != current.SourceID || id.ProducerSessionId != current.SessionID || id.CaptureEpoch != current.CaptureEpoch || id.DestinationId != current.DestinationID || id.AckScope != current.AckScope {
			return ErrIdentity
		}
	}
	if s.destinationBlockRequested || s.destinationAccess().Mode == destinationaccess.Blocked {
		return ErrDestinationBlocked
	}
	return nil
}
