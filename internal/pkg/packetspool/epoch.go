package packetspool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// validCheckpointIdentity accepts legacy checkpoints without migration. A v2
// checkpoint is the single publication point for an epoch change: the immutable
// initialization anchor must still match the separately protected identity file.
// Version 3 adds the sticky provenance profile without requiring epoch rotation.
// Version 4 adds durable sender retirement; it supports either provenance profile.
func (s *Spool) validCheckpointIdentity(next state) bool {
	if !s.matches(next.Identity) {
		return false
	}
	if next.Version == 3 || next.Version == 4 {
		if next.Version == 3 && next.OfflineProvenanceVersion != 1 || next.Version == 4 && next.OfflineProvenanceVersion > 1 {
			return false
		}
		if next.EpochGeneration == 0 {
			return next.Identity == s.originIdentity && next.OriginIdentity == nil
		}
		return next.OriginIdentity != nil && *next.OriginIdentity == s.originIdentity && next.Identity.SessionID != s.originIdentity.SessionID
	}
	if next.OfflineProvenanceVersion != 0 {
		return false
	}
	switch next.Version {
	case 1:
		return next.Identity == s.originIdentity && next.OriginIdentity == nil && next.EpochGeneration == 0
	case 2:
		return next.OriginIdentity != nil && *next.OriginIdentity == s.originIdentity && next.EpochGeneration > 0 && next.Identity.SessionID != s.originIdentity.SessionID
	default:
		return false
	}
}

// RotateCaptureEpoch begins a new finite pass after the caller has joined the
// old producer and payload stream and settled receiver custody. It does not
// reconnect transport, publish policy or renew authorization. The exclusive
// store owner and configured resource/encryption limits remain unchanged.
//
// A fresh producer session prevents old receipts from aliasing reset sequence
// numbers: legacy Ack and AckLossCoverage bindings do not include capture epoch.
// The caller supplies a fresh physical epoch. An explicit Config.CaptureEpoch
// pins this store and forbids rotation to a different epoch.
//
// Version 2 is published by one atomic checkpoint replacement; identity.packetspool
// remains the immutable bootstrap anchor. Legacy stores remain v1 until rotation;
// prepared stores retain their provenance fence through every rotation. Once
// sender retirement has been selected (v4), each new rotation requires a
// confirmed retirement and preserves that format with fresh retirement flags.
// Old binaries reject v2. An uncertain result freezes mutation until reopen;
// recovery observes exactly the old or new checkpoint, never a mixed identity.
// A committed error may already expose the new Identity; OutcomeOf reports it.
// Retrying the same target is a no-op only while that new epoch is pristine.
func (s *Spool) RotateCaptureEpoch(ctx context.Context, newEpoch string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.available(); err != nil {
		return err
	}
	if s.usage != nil {
		if usage := s.usage.Stats(); usage.Faulted || usage.Closed {
			return securestore.ErrUsageFault
		}
	}
	if s.cleanupErr != nil || len(s.orphans) != 0 {
		return errors.Join(ErrCleanup, s.cleanupErr)
	}
	if len(s.state.Records) != 0 || len(s.state.Losses) != 0 || s.state.AckedSequence != s.state.LastSequence {
		return ErrEpochPending
	}
	if s.state.Version == 4 && !s.state.RetirementConfirmed && newEpoch != s.state.Identity.CaptureEpoch {
		return ErrRetirementPending
	}
	if !validID(newEpoch) || s.config.CaptureEpoch != "" && newEpoch != s.config.CaptureEpoch {
		return ErrIdentity
	}
	if newEpoch == s.state.Identity.CaptureEpoch {
		if s.state.EpochGeneration > 0 && s.state.LastSequence == 0 {
			return nil
		}
		return ErrIdentity
	}
	if s.state.EpochGeneration == math.MaxUint64 {
		return errors.New("packet spool capture epoch generation exhausted")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return fmt.Errorf("generate packet spool producer session: %w", err)
	}
	session := hex.EncodeToString(random[:])
	if session == s.state.Identity.SessionID || session == s.originIdentity.SessionID {
		return errors.New("packet spool producer session collision")
	}
	next := state{Version: 2, Identity: s.state.Identity, LossVersion: s.state.LossVersion, LossProducts: s.state.LossProducts, EpochGeneration: s.state.EpochGeneration + 1}
	if s.state.OfflineProvenanceVersion != 0 {
		next.Version, next.OfflineProvenanceVersion = 3, s.state.OfflineProvenanceVersion
	}
	if s.state.Version == 4 {
		next.Version = 4
	}
	if s.state.DestinationAccess != nil {
		access := *s.state.DestinationAccess
		next.DestinationAccess = &access
	}
	anchor := s.originIdentity
	next.OriginIdentity = &anchor
	next.Identity.SessionID, next.Identity.CaptureEpoch = session, newEpoch
	if err := ctx.Err(); err != nil {
		return err
	}
	committed, err := s.commit(next)
	if err != nil {
		outcome := securestore.NotCommitted
		if committed {
			outcome = securestore.Committed
		} else if s.uncertain {
			outcome = securestore.Uncertain
		}
		return &securestore.CommitError{Outcome: outcome, Op: "rotate packet spool capture epoch", Err: err}
	}
	return nil
}
