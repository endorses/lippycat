package packetspool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// validCheckpointIdentity accepts legacy checkpoints without migration. A v2
// checkpoint is the single publication point for an epoch change: the immutable
// initialization anchor must still match the separately protected identity file.
// Version 3 adds the sticky provenance profile without requiring epoch rotation.
// Version 4 adds durable sender retirement; it supports either provenance profile.
// Version 5 adds physical fragment groups and requires exact file provenance.
// Version 6 adds live physical fragment groups independently of file profiles.
// Version 7 adds physical TCP SIP groups for finite file input.
// Version 8 adds live physical TCP SIP groups independently of file profiles.
// Version 9 selects fragmented finite TCP SIP originals for this spool.
func (s *Spool) validCheckpointIdentity(next state) bool {
	if !s.matches(next.Identity) || !validCheckpointProfile(next) {
		return false
	}
	if next.EpochGeneration == 0 {
		return next.Version != 2 && next.Identity == s.originIdentity && next.OriginIdentity == nil
	}
	return next.Version != 1 && next.OriginIdentity != nil && *next.OriginIdentity == s.originIdentity && next.Identity.SessionID != s.originIdentity.SessionID
}

func validCheckpointProfile(next state) bool {
	if next.Version < fragmentOriginalsCheckpointVersion && next.FragmentOriginalsVersion != 0 ||
		next.Version < liveFragmentCheckpointVersion && next.LiveFragmentOriginalsVersion != 0 ||
		next.Version < offlineTCPCheckpointVersion && next.OfflineTCPOriginalsVersion != 0 ||
		next.Version < liveTCPCheckpointVersion && next.LiveTCPOriginalsVersion != 0 {
		return false
	}
	switch next.Version {
	case 1, 2:
		return next.OfflineProvenanceVersion == 0
	case offlineProvenanceCheckpointVersion:
		return next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion
	case retirementCheckpointVersion:
		return next.OfflineProvenanceVersion <= packetwire.OfflineProvenanceVersion
	case fragmentOriginalsCheckpointVersion:
		return next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion && next.FragmentOriginalsVersion == packetwire.FragmentOriginalsVersion
	case liveFragmentCheckpointVersion:
		return next.LiveFragmentOriginalsVersion == packetwire.LiveFragmentOriginalsVersion &&
			next.OfflineProvenanceVersion <= packetwire.OfflineProvenanceVersion && (next.FragmentOriginalsVersion == 0 ||
			next.FragmentOriginalsVersion == packetwire.FragmentOriginalsVersion && next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion)
	case offlineTCPCheckpointVersion:
		return next.OfflineTCPOriginalsVersion == packetwire.OfflineTCPOriginalsVersion &&
			next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion &&
			next.FragmentOriginalsVersion <= packetwire.FragmentOriginalsVersion &&
			next.LiveFragmentOriginalsVersion <= packetwire.LiveFragmentOriginalsVersion
	case liveTCPCheckpointVersion:
		return next.LiveTCPOriginalsVersion == packetwire.LiveTCPOriginalsVersion &&
			next.OfflineProvenanceVersion <= packetwire.OfflineProvenanceVersion &&
			next.FragmentOriginalsVersion <= packetwire.FragmentOriginalsVersion &&
			next.LiveFragmentOriginalsVersion <= packetwire.LiveFragmentOriginalsVersion &&
			next.OfflineTCPOriginalsVersion <= packetwire.OfflineTCPOriginalsVersion &&
			(next.FragmentOriginalsVersion == 0 && next.OfflineTCPOriginalsVersion == 0 ||
				next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion)
	case offlineTCPFragmentCheckpointVersion:
		return next.OfflineTCPOriginalsVersion == packetwire.OfflineTCPFragmentOriginalsVersion &&
			next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion &&
			next.FragmentOriginalsVersion <= packetwire.FragmentOriginalsVersion &&
			next.LiveFragmentOriginalsVersion <= packetwire.LiveFragmentOriginalsVersion &&
			next.LiveTCPOriginalsVersion <= packetwire.LiveTCPOriginalsVersion
	case liveTCPFragmentCheckpointVersion:
		return next.LiveTCPOriginalsVersion == packetwire.LiveTCPFragmentOriginalsVersion &&
			next.OfflineProvenanceVersion <= packetwire.OfflineProvenanceVersion &&
			next.FragmentOriginalsVersion <= packetwire.FragmentOriginalsVersion &&
			next.LiveFragmentOriginalsVersion <= packetwire.LiveFragmentOriginalsVersion &&
			next.OfflineTCPOriginalsVersion <= packetwire.OfflineTCPFragmentOriginalsVersion &&
			(next.FragmentOriginalsVersion == 0 && next.OfflineTCPOriginalsVersion == 0 ||
				next.OfflineProvenanceVersion == packetwire.OfflineProvenanceVersion)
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
// sender retirement or fragment originals have been selected (v4 or later), each
// new rotation requires a confirmed retirement and preserves both the format
// and the physical original profiles with fresh retirement flags.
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
	if s.state.Version >= retirementCheckpointVersion && !s.state.RetirementConfirmed && newEpoch != s.state.Identity.CaptureEpoch {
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
	next := state{
		Version:                      max(s.state.Version, 2),
		Identity:                     s.state.Identity,
		LossVersion:                  s.state.LossVersion,
		LossProducts:                 s.state.LossProducts,
		EpochGeneration:              s.state.EpochGeneration + 1,
		OfflineProvenanceVersion:     s.state.OfflineProvenanceVersion,
		FragmentOriginalsVersion:     s.state.FragmentOriginalsVersion,
		LiveFragmentOriginalsVersion: s.state.LiveFragmentOriginalsVersion,
		OfflineTCPOriginalsVersion:   s.state.OfflineTCPOriginalsVersion,
		LiveTCPOriginalsVersion:      s.state.LiveTCPOriginalsVersion,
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
