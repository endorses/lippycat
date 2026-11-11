package source

import (
	"errors"
	"fmt"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// reserveSIPMetadata precedes encoding/copying metadata into a native envelope.
// Its string referents stay charged to the retained analysis result.
func reserveSIPMetadata(owner *sipretention.Owner, metadata *data.PacketMetadata) (*sipretention.Lease, error) {
	if owner == nil || metadata == nil {
		return nil, nil
	}
	lease, err := grpcadapter.ReserveMetadata(owner, metadata)
	if err != nil {
		return nil, fmt.Errorf("retain encoded SIP metadata: %w", err)
	}
	return lease, nil
}

// ReportSIPRetentionError preserves the first resource refusal for finite input
// while allowing already accepted records to drain normally.
func (s *LocalSource) ReportSIPRetentionError(err error) {
	if err == nil {
		return
	}
	s.sipRetentionErrorOnce.Do(func() {
		logger.Warn("SIP capture retention refused", "error", err)
		if len(s.config.OfflineFiles) > 0 {
			s.recordOfflineError(err)
		}
	})
}

// SetSIPRetention binds the capture owner before any source work starts.
func (s *LocalSource) SetSIPRetention(owner *sipretention.Owner) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.stopped {
		return errors.New("SIP retention must be configured before source start")
	}
	if owner == nil {
		return errors.New("SIP retention owner is required")
	}
	s.smsMu.Lock()
	defer s.smsMu.Unlock()
	if s.smsFlow != nil {
		if err := s.smsFlow.SetSIPRetention(owner); err != nil {
			return fmt.Errorf("bind local SMS retention: %w", err)
		}
	}
	s.sipRetention = owner
	return nil
}
