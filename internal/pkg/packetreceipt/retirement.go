package packetreceipt

import (
	"errors"
	"sort"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"google.golang.org/protobuf/proto"
)

// ErrRetirementPending means the retirement request is durably sealed but no
// retired receipt is available until local consumer settlement is committed.
var ErrRetirementPending = errors.New("raw custody retirement awaits consumer settlement")

// ErrSessionSealed rejects new payload or loss coverage after retirement was requested.
// Previously accepted duplicate receipts remain available until final retirement.
var ErrSessionSealed = errors.New("raw custody session is sealed for retirement")

func canonicalRetirement(message *data.ReliablePacketMessage) bool {
	return message.Batch == nil && len(message.Losses) == 0 && message.LossGeneration == 0 && !message.CurrentCapture && len(message.LearnedEvidenceVersions) == 0 && message.RawLinkTypeBits == 0 && message.PacketViewProfile == 0 && message.SessionRetirementVersion == 0 && message.OfflineProvenanceVersion == 0 && len(message.ProtoReflect().GetUnknown()) == 0
}
func sessionProcessed(session *custodySession) bool {
	for _, record := range session.Records {
		if !record.Processed {
			return false
		}
	}
	return true
}

// PendingRetirements lists sealed sessions whose accepted batches are processed.
// It never authorizes protocol EOF; the caller joins configured output consumers
// before CompleteRetirement. Request identity and history survive restart.
func (s *Store) PendingRetirements(limit int) ([]*data.RawPacketIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, errors.New("raw retirement replay limit must be positive")
	}
	keys := make([]string, 0, len(s.state.Sessions))
	for key, session := range s.state.Sessions {
		if session.RetirementRequested && !session.Retired && sessionProcessed(session) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:limit]
	}
	result := make([]*data.RawPacketIdentity, 0, len(keys))
	for _, key := range keys {
		result = append(result, proto.Clone(s.state.Sessions[key].Identity).(*data.RawPacketIdentity))
	}
	return result, nil
}

// CompleteRetirement commits only a previously requested, fully processed
// session. The caller must first join its configured sink admission and flush.
// Neither this transaction nor transport retirement finalizes shared analyses.
func (s *Store) CompleteRetirement(id *data.RawPacketIdentity) (*data.RawPacketReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		return nil, err
	}
	if err := ValidIdentity(id); err != nil {
		return nil, err
	}
	key, err := sessionKey(id)
	if err != nil {
		return nil, err
	}
	session := s.state.Sessions[key]
	if session == nil {
		return nil, errors.New("unknown raw custody retirement session")
	}
	receipt := &data.RawPacketReceipt{Identity: proto.Clone(id).(*data.RawPacketIdentity), Retired: true}
	if session.Retired {
		return receipt, nil
	}
	if !session.RetirementRequested {
		return nil, errors.New("raw custody retirement was not requested")
	}
	if !sessionProcessed(session) {
		return nil, ErrRetirementPending
	}
	next := s.clone()
	next.Sessions[key].Retired = true
	outcome, err := s.commitOutcome(next)
	if err != nil {
		return nil, &securestore.CommitError{Op: "complete raw custody retirement", Outcome: outcome, Err: err}
	}
	return receipt, nil
}

// SessionRetirementVersion requires joined accepted consumers and configured
// output flush before a retired receipt. It does not authorize parser EOF.
const SessionRetirementVersion uint32 = 1

func ValidateSessionRetirementVersion(version uint32) error {
	if version > SessionRetirementVersion {
		return errors.New("unsupported raw session retirement version")
	}
	return nil
}

func ValidateSessionRetirementSelection(offer, selected uint32) error {
	if err := ValidateSessionRetirementVersion(offer); err != nil {
		return err
	}
	if err := ValidateSessionRetirementVersion(selected); err != nil {
		return err
	}
	if selected > offer {
		return errors.New("unoffered raw session retirement selection")
	}
	return nil
}

// ValidateSessionRetirementReceipt preserves all legacy version-zero signing
// inputs. A nonzero contract is meaningful only for a canonical retired receipt.
func ValidateSessionRetirementReceipt(receipt *data.RawPacketReceipt) error {
	if receipt == nil {
		return errors.New("raw receipt is required")
	}
	if err := ValidateSessionRetirementVersion(receipt.SessionRetirementVersion); err != nil {
		return err
	}
	if receipt.SessionRetirementVersion != 0 && (!receipt.Retired || receipt.Sequence != 0 || receipt.LossGeneration != 0 || len(receipt.ContentSha256) != 0 || len(receipt.Losses) != 0) {
		return errors.New("raw session retirement version requires canonical retired receipt")
	}
	return nil
}
