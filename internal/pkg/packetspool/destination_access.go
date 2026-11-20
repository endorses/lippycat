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

// EnableDestinationAfterAuthentication requires the caller to authenticate
// current credentials against this same logical destination and receipt scope.
// Full identity and generation checks prevent a stale connection from enabling
// a replacement producer or clearing a later block.
func (s *Spool) EnableDestinationAfterAuthentication(id Identity, expected destinationaccess.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.retirementAvailable(); err != nil {
		return err
	}
	if id != s.state.Identity {
		return ErrIdentity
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
