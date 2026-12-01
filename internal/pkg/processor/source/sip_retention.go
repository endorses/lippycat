package source

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// The caller abandons one concrete packet product on refusal. Earlier parser
// reservations do not establish that a packet was ready for publication.
func (s *LocalSource) reserveSIPMetadata(owner *sipretention.Owner, metadata *data.PacketMetadata, legacyDrop bool) (*sipretention.Lease, error) {
	if owner == nil || metadata == nil {
		return nil, nil
	}
	lease, err := grpcadapter.ReserveMetadata(owner, metadata)
	if err == nil {
		if !s.stats.nativeSIPMetadataRetentionReported.Load() {
			// In-process publishers may supply an owner with the packet.
			s.stats.nativeSIPMetadataRetentionReported.Store(true)
		}
		return lease, nil
	}
	s.stats.counterMu.RLock()
	s.stats.nativeSIPMetadataRetentionReported.Store(true)
	if errors.Is(err, sipretention.ErrPayloadFull) || errors.Is(err, sipretention.ErrMetadataFull) {
		counterutil.Add(&s.stats.nativeSIPMetadataRetentionRefused, 1, &s.stats.countersSaturated)
	}
	if legacyDrop {
		counterutil.Add(&s.stats.packetsDropped, 1, &s.stats.countersSaturated)
	}
	s.stats.counterMu.RUnlock()
	return nil, fmt.Errorf("retain encoded SIP metadata: %w", err)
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
	s.stats.nativeSIPMetadataRetentionReported.Store(true)
	return nil
}
