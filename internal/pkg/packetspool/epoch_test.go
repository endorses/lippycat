package packetspool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func epochConfig(t *testing.T, encrypted bool) Config {
	t.Helper()
	cfg := testConfig(t)
	if encrypted {
		keyPath := filepath.Join(t.TempDir(), "key")
		require.NoError(t, os.WriteFile(keyPath, bytes.Repeat([]byte{0x61}, 32), 0600))
		keys, err := securestore.LoadKeyring(securestore.KeyConfig{Active: securestore.KeyRef{ID: "epoch-key", File: keyPath}})
		require.NoError(t, err)
		cfg.Protection, cfg.Keys = Encrypted, keys
	}
	return cfg
}
func reopenEpochSpool(t *testing.T, cfg Config, s *Spool) *Spool {
	t.Helper()
	require.NoError(t, s.Close())
	next, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, next.Close()) })
	return next
}
func TestRotateCaptureEpochPreservesOwnerAndRejectsOldReceipts(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			cfg.MaxRecords, cfg.Policy = 1, DropNew
			s := createSpool(t, cfg)
			old := s.Identity()
			anchorBefore, err := os.ReadFile(filepath.Join(cfg.Directory, identityName))
			require.NoError(t, err)
			_, err = s.Enqueue(packet("old retained"))
			require.NoError(t, err)
			_, err = s.Enqueue(packet("old omission"))
			require.NoError(t, err)
			losses, err := s.PendingLosses()
			require.NoError(t, err)
			confirm(t, s, losses)
			ack(t, s, 2)
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "pass-two"))
			next := s.Identity()
			require.NotEqual(t, old.SessionID, next.SessionID)
			require.Equal(t, "pass-two", next.CaptureEpoch)
			require.Equal(t, old.SourceID, next.SourceID)
			require.Equal(t, old.DestinationID, next.DestinationID)
			require.Equal(t, old.AckScope, next.AckScope)
			require.Equal(t, old.Protection, next.Protection)
			require.EqualValues(t, 2, s.state.Version)
			require.EqualValues(t, 1, s.state.EpochGeneration)
			require.Equal(t, old, *s.state.OriginIdentity)
			require.Zero(t, s.Status().LastSequence)
			require.Zero(t, s.Status().AckedSequence)
			require.EqualValues(t, 1, s.Status().DroppedRecords)
			anchorAfter, err := os.ReadFile(filepath.Join(cfg.Directory, identityName))
			require.NoError(t, err)
			require.Equal(t, anchorBefore, anchorAfter, "rotation must not create a two-file identity publication")
			_, err = Open(cfg)
			require.ErrorIs(t, err, securestore.ErrLocked)
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "pass-two"))
			require.Equal(t, next, s.Identity(), "pristine retry must not assign a second identity")
			record, err := s.Enqueue(packet("new evidence"))
			require.NoError(t, err)
			require.EqualValues(t, 1, record.Sequence)
			require.Equal(t, next.SessionID, record.Batch.ProducerSessionId)
			require.Equal(t, next.CaptureEpoch, record.Batch.CaptureEpoch)
			require.ErrorIs(t, s.Ack(old.SourceID, old.SessionID, old.DestinationID, old.AckScope, 1), ErrIdentity)
			require.ErrorIs(t, s.AckLossCoverage(old.SourceID, old.SessionID, old.DestinationID, old.AckScope, losses), ErrIdentity)
			require.True(t, s.Contains(1))
			oldInput := packet("late old producer")
			oldInput.HunterId, oldInput.ProducerSessionId, oldInput.CaptureEpoch = old.SourceID, old.SessionID, old.CaptureEpoch
			_, err = s.Enqueue(oldInput)
			require.ErrorIs(t, err, ErrIdentity)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, next, s.Identity())
			items, err := s.BatchesAfter(0, 2)
			require.NoError(t, err)
			require.Len(t, items, 1)
			require.Equal(t, "new evidence", string(items[0].Packets[0].Data))
			ack(t, s, 1)
			require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "pass-two"), ErrIdentity, "a used epoch cannot be silently restarted")
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "pass-three"))
			require.EqualValues(t, 2, s.state.EpochGeneration)
			require.Equal(t, old, *s.state.OriginIdentity)
			require.NotEqual(t, next.SessionID, s.Identity().SessionID)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, "pass-three", s.Identity().CaptureEpoch)
		})
	}
}

func TestRotateCaptureEpochRejectsUnsettledOrInvalidState(t *testing.T) {
	for _, mode := range []string{"record", "loss", "confirmed-loss", "unreceipted-frontier", "cleanup", "orphan", "uncertain", "closed", "pinned", "invalid", "same", "generation-exhausted", "crypto-closed"} {
		t.Run(mode, func(t *testing.T) {
			cfg := epochConfig(t, mode == "crypto-closed")
			if mode == "pinned" {
				cfg.CaptureEpoch = "pinned"
			}
			cfg.MaxRecords, cfg.Policy = 1, DropNew
			s := createSpool(t, cfg)
			want := ErrIdentity
			switch mode {
			case "record":
				_, err := s.Enqueue(packet("pending"))
				require.NoError(t, err)
				want = ErrEpochPending
			case "loss", "confirmed-loss":
				_, err := s.Enqueue(packet("retained"))
				require.NoError(t, err)
				_, err = s.Enqueue(packet("omitted"))
				require.NoError(t, err)
				if mode == "confirmed-loss" {
					loss, err := s.PendingLosses()
					require.NoError(t, err)
					confirm(t, s, loss)
				}
				want = ErrEpochPending
			case "unreceipted-frontier":
				s.state.LastSequence = 1
				want = ErrEpochPending
			case "cleanup":
				s.cleanupErr = errors.New("pending unlink")
				want = ErrCleanup
			case "orphan":
				s.orphans[recordName(1)] = struct{}{}
				want = ErrCleanup
			case "uncertain":
				s.uncertain = true
				want = ErrUncertain
			case "closed":
				require.NoError(t, s.Close())
				want = ErrClosed
			case "generation-exhausted":
				s.state.EpochGeneration = math.MaxUint64
				want = nil
			case "crypto-closed":
				require.NoError(t, s.usage.Close())
				want = securestore.ErrUsageFault
			}
			before := cloneState(s.state)
			target := "next"
			if mode == "invalid" {
				target = "invalid\x00epoch"
			}
			if mode == "same" {
				target = s.Identity().CaptureEpoch
			}
			err := s.RotateCaptureEpoch(t.Context(), target)
			if want == nil {
				require.ErrorContains(t, err, "generation exhausted")
			} else {
				require.ErrorIs(t, err, want)
			}
			require.Equal(t, before, s.state)
			// An artificial orphan was never a real file and must not affect cleanup.
			if mode == "orphan" {
				delete(s.orphans, recordName(1))
			}
		})
	}
}
func TestRotateCaptureEpochCancellationBeforePublication(t *testing.T) {
	s := createSpool(t, testConfig(t))
	before := s.Identity()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, s.RotateCaptureEpoch(ctx, "next"), context.Canceled)
	require.Equal(t, before, s.Identity())
	// Cancellation after the atomic publication cannot turn a durable new epoch
	// into an apparent abort. The result follows the actual commit outcome.
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	replace := s.fs.replace
	s.fs.replace = func(name string, data []byte) (securestore.Outcome, error) {
		out, err := replace(name, data)
		cancel()
		return out, err
	}
	require.NoError(t, s.RotateCaptureEpoch(ctx, "next"))
	require.Equal(t, "next", s.Identity().CaptureEpoch)
}

func TestRotateCaptureEpochRecoversSingleCheckpointPublication(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, fault := range []string{"before", "uncertain-old", "uncertain-new", "committed-error"} {
			t.Run(fmt.Sprintf("encrypted=%t/%s", encrypted, fault), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				_, err := s.Enqueue(packet("settled prefix"))
				require.NoError(t, err)
				ack(t, s, 1)
				old := s.Identity()
				before, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
				require.NoError(t, err)
				replace := s.fs.replace
				injected := errors.New("injected epoch checkpoint failure")
				s.fs.replace = func(name string, data []byte) (securestore.Outcome, error) {
					require.Equal(t, stateName, name)
					switch fault {
					case "before":
						return securestore.NotCommitted, injected
					case "uncertain-old":
						return securestore.Uncertain, injected
					case "uncertain-new":
						out, err := replace(name, data)
						require.Equal(t, securestore.Committed, out)
						require.NoError(t, err)
						return securestore.Uncertain, injected
					default:
						out, err := replace(name, data)
						return out, errors.Join(err, injected)
					}
				}
				err = s.RotateCaptureEpoch(t.Context(), "next")
				require.ErrorIs(t, err, injected)
				expected := securestore.NotCommitted
				if fault == "uncertain-old" || fault == "uncertain-new" {
					expected = securestore.Uncertain
					require.ErrorIs(t, err, ErrUncertain)
				} else if fault == "committed-error" {
					expected = securestore.Committed
				}
				require.Equal(t, expected, securestore.OutcomeOf(err))
				require.Equal(t, expected == securestore.Uncertain, s.Status().DurabilityUncertain)
				if fault == "committed-error" {
					require.Equal(t, "next", s.Identity().CaptureEpoch)
				} else {
					require.Equal(t, old, s.Identity())
				}
				if fault == "before" {
					after, err := os.ReadFile(filepath.Join(cfg.Directory, stateName))
					require.NoError(t, err)
					require.Equal(t, before, after)
				}
				if expected == securestore.Uncertain {
					_, err = s.Enqueue(packet("must not admit during uncertainty"))
					require.ErrorIs(t, err, ErrUncertain)
					require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "another"), ErrUncertain)
				}
				s = reopenEpochSpool(t, cfg, s)
				if fault == "uncertain-new" || fault == "committed-error" {
					require.Equal(t, "next", s.Identity().CaptureEpoch)
					require.NotEqual(t, old.SessionID, s.Identity().SessionID)
					require.Zero(t, s.Status().LastSequence)
					current := s.Identity()
					require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next"))
					require.Equal(t, current, s.Identity())
				} else {
					require.Equal(t, old, s.Identity())
					require.EqualValues(t, 1, s.Status().LastSequence)
					require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next"))
				}
				stored, err := s.Enqueue(packet("new pass"))
				require.NoError(t, err)
				require.EqualValues(t, 1, stored.Sequence)
				ack(t, s, 1)
				s = reopenEpochSpool(t, cfg, s)
				require.Equal(t, "next", s.Identity().CaptureEpoch)
				require.Zero(t, s.Status().PendingRecords)
			})
		}
	}
}

func TestEpochCheckpointRejectsMismatchedAnchorAndMalformedVersion(t *testing.T) {
	for _, mutation := range []string{"anchor", "session", "generation", "version", "legacy-identity", "legacy-extension"} {
		t.Run(mutation, func(t *testing.T) {
			cfg := testConfig(t)
			s := createSpool(t, cfg)
			old := s.Identity()
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next"))
			next := cloneState(s.state)
			anchor := *next.OriginIdentity
			next.OriginIdentity = &anchor
			switch mutation {
			case "anchor":
				next.OriginIdentity.SessionID = "wrong-anchor"
			case "session":
				next.Identity.SessionID = old.SessionID
			case "generation":
				next.EpochGeneration = 0
			case "version":
				next.Version = 3
			case "legacy-identity":
				next = state{Version: 1, Identity: next.Identity}
			case "legacy-extension":
				next = state{Version: 1, Identity: old, OriginIdentity: &anchor, EpochGeneration: 1}
			}
			raw, err := json.Marshal(next)
			require.NoError(t, err)
			encoded, err := s.protect(stateName, raw, false)
			require.NoError(t, err)
			_, err = s.fs.replace(stateName, encoded)
			require.NoError(t, err)
			require.NoError(t, s.Close())
			_, err = Open(cfg)
			require.ErrorIs(t, err, ErrIdentity)
		})
	}
}

func TestRotateCaptureEpochDoesNotLoseExclusiveOwnership(t *testing.T) {
	cfg := testConfig(t)
	s := createSpool(t, cfg)
	var workers sync.WaitGroup
	workers.Add(1)
	opened := make(chan error, 1)
	go func() {
		defer workers.Done()
		other, err := Open(cfg)
		if other != nil {
			err = errors.Join(err, other.Close())
		}
		opened <- err
	}()
	require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next"))
	workers.Wait()
	require.ErrorIs(t, <-opened, securestore.ErrLocked)
}

func TestEpochPinAppliesToCurrentCheckpointNotBootstrapAnchor(t *testing.T) {
	cfg := testConfig(t)
	s := createSpool(t, cfg)
	old := s.Identity()
	require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next"))
	next := s.Identity()
	require.NoError(t, s.Close())
	pinned := cfg
	pinned.CaptureEpoch = old.CaptureEpoch
	_, err := Open(pinned)
	require.ErrorIs(t, err, ErrIdentity)
	pinned.CaptureEpoch = "next"
	current, err := Open(pinned)
	require.NoError(t, err)
	defer func() { require.NoError(t, current.Close()) }()
	require.Equal(t, next, current.Identity())
	require.Equal(t, old, current.originIdentity)
	require.ErrorIs(t, current.RotateCaptureEpoch(t.Context(), "another"), ErrIdentity)
	require.NoError(t, current.RotateCaptureEpoch(t.Context(), "next"), "same pristine epoch retry does not change the pinned identity")
}
