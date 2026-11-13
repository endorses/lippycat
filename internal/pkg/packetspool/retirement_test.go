package packetspool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestRetirementSealPersistsTailAndConfirmedRotation(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, profile := range []uint32{0, 1} {
			t.Run(fmt.Sprintf("encrypted=%t/profile=%d", encrypted, profile), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				cfg.MaxRecords = 1
				cfg.Policy = DropNew
				s := createSpool(t, cfg)
				id := s.Identity()
				if profile != 0 {
					require.NoError(t, s.PrepareOfflineProvenance(profile))
				}
				anchor, err := os.ReadFile(filepath.Join(cfg.Directory, identityName))
				require.NoError(t, err)
				first, err := s.Enqueue(packet("accepted prefix"))
				require.NoError(t, err)
				_, err = s.Enqueue(packet("exact omission"))
				require.NoError(t, err)
				before := cloneState(s.state)
				require.NoError(t, s.SealForRetirement(t.Context(), id, 2))
				require.EqualValues(t, 4, s.state.Version)
				require.True(t, s.Status().RetirementRequested)
				require.False(t, s.Status().RetirementConfirmed)
				require.Equal(t, before.Records, s.state.Records)
				require.Equal(t, before.Losses, s.state.Losses)
				require.NoError(t, s.SealForRetirement(t.Context(), id, 2))
				// No cleanup, validation, expiry, or sequence assignment is permitted here.
				creates, replaces := s.fs.create, s.fs.replace
				s.fs.create = func(string, []byte) (securestore.Outcome, error) {
					t.Fatal("sealed enqueue created payload")
					return securestore.NotCommitted, nil
				}
				s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
					t.Fatal("sealed enqueue mutated checkpoint")
					return securestore.NotCommitted, nil
				}
				_, err = s.Enqueue(nil)
				require.ErrorIs(t, err, ErrRetirementSealed)
				require.Equal(t, uint64(2), s.Status().LastSequence)
				s.fs.create, s.fs.replace = creates, replaces
				s = reopenEpochSpool(t, cfg, s)
				require.Equal(t, id, s.Identity())
				require.True(t, s.Status().RetirementRequested)
				batches, err := s.BatchesAfter(0, 10)
				require.NoError(t, err)
				require.Len(t, batches, 1)
				require.Equal(t, "accepted prefix", string(batches[0].Packets[0].Data))
				require.ErrorIs(t, s.ConfirmRetirement(id), ErrEpochPending)
				losses, err := s.PendingLosses()
				require.NoError(t, err)
				require.Len(t, losses.Ranges, 1)
				confirm(t, s, losses)
				ack(t, s, first.Sequence)
				require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "next-pass"), ErrRetirementPending)
				require.NoError(t, s.ConfirmRetirement(id))
				require.NoError(t, s.ConfirmRetirement(id))
				s = reopenEpochSpool(t, cfg, s)
				require.True(t, s.Status().RetirementConfirmed)
				require.NoError(t, s.PrepareOfflineProvenance(1))
				require.EqualValues(t, 4, s.state.Version)
				require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"))
				next := s.Identity()
				require.NotEqual(t, id.SessionID, next.SessionID)
				require.False(t, s.Status().RetirementRequested)
				require.False(t, s.Status().RetirementConfirmed)
				require.EqualValues(t, 4, s.state.Version)
				require.EqualValues(t, 1, s.OfflineProvenanceVersion())
				require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-pass"), "pristine rotation retry remains idempotent")
				require.ErrorIs(t, s.RotateCaptureEpoch(t.Context(), "third-pass"), ErrRetirementPending)
				require.ErrorIs(t, s.ConfirmRetirement(id), ErrIdentity)
				_, err = s.Enqueue(packet("new pass"))
				require.NoError(t, err)
				require.ErrorIs(t, s.Ack(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 1), ErrIdentity)
				after, err := os.ReadFile(filepath.Join(cfg.Directory, identityName))
				require.NoError(t, err)
				require.Equal(t, anchor, after)
				s = reopenEpochSpool(t, cfg, s)
				require.Equal(t, next, s.Identity())
				require.EqualValues(t, 4, s.state.Version)
			})
		}
	}
}

func TestRetirementSealAllowsNormalAgeLossAndEmptyEpoch(t *testing.T) {
	cfg := testConfig(t)
	now := time.Unix(100, 0)
	cfg.Clock = func() time.Time { return now }
	cfg.MaxAge = time.Second
	s := createSpool(t, cfg)
	id := s.Identity()
	_, err := s.Enqueue(packet("ages after seal"))
	require.NoError(t, err)
	require.NoError(t, s.SealForRetirement(t.Context(), id, 1))
	now = now.Add(time.Second)
	losses, err := s.PendingLosses()
	require.NoError(t, err)
	require.Len(t, losses.Ranges, 1)
	require.Equal(t, "expired", losses.Ranges[0].Reason)
	confirm(t, s, losses)
	require.NoError(t, s.ConfirmRetirement(id))
	require.NoError(t, s.RotateCaptureEpoch(t.Context(), "empty-next"))
	id = s.Identity()
	require.NoError(t, s.SealForRetirement(t.Context(), id, 0))
	require.NoError(t, s.ConfirmRetirement(id))
}

func TestRetirementPublicationOutcomes(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, operation := range []string{"seal", "confirm"} {
			for _, fault := range []string{"before", "uncertain-old", "uncertain-new", "committed-error"} {
				t.Run(fmt.Sprintf("encrypted=%t/%s/%s", encrypted, operation, fault), func(t *testing.T) {
					cfg := epochConfig(t, encrypted)
					s := createSpool(t, cfg)
					id := s.Identity()
					if operation == "confirm" {
						require.NoError(t, s.SealForRetirement(t.Context(), id, 0))
					}
					before := cloneState(s.state)
					replace := s.fs.replace
					injected := errors.New("retirement publication fault")
					s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
						require.Equal(t, stateName, name)
						switch fault {
						case "before":
							return securestore.NotCommitted, injected
						case "uncertain-old":
							return securestore.Uncertain, injected
						case "uncertain-new":
							out, err := replace(name, raw)
							require.Equal(t, securestore.Committed, out)
							require.NoError(t, err)
							return securestore.Uncertain, injected
						default:
							out, err := replace(name, raw)
							return out, errors.Join(err, injected)
						}
					}
					apply := func() error {
						if operation == "seal" {
							return s.SealForRetirement(t.Context(), id, 0)
						}
						return s.ConfirmRetirement(id)
					}
					err := apply()
					require.ErrorIs(t, err, injected)
					want := securestore.NotCommitted
					if fault == "committed-error" {
						want = securestore.Committed
					} else if fault == "uncertain-old" || fault == "uncertain-new" {
						want = securestore.Uncertain
					}
					require.Equal(t, want, securestore.OutcomeOf(err))
					require.Equal(t, id, s.Identity())
					if want == securestore.Uncertain {
						require.ErrorIs(t, apply(), ErrUncertain)
					}
					if want == securestore.NotCommitted {
						require.Equal(t, before, s.state)
					}
					if want == securestore.Committed {
						require.NoError(t, apply(), "committed-error retry publishes nothing")
					}
					s = reopenEpochSpool(t, cfg, s)
					published := fault == "uncertain-new" || fault == "committed-error"
					require.Equal(t, published || operation == "confirm", s.Status().RetirementRequested)
					require.Equal(t, published && operation == "confirm", s.Status().RetirementConfirmed)
					require.Equal(t, id, s.Identity())
					require.NoError(t, apply())
				})
			}
		}
	}
}

func TestRetirementRefusesInvalidBoundaryWithoutMutation(t *testing.T) {
	for _, mode := range []string{"identity", "frontier", "cancel", "cleanup", "orphan", "uncertain", "closed", "crypto-closed"} {
		t.Run(mode, func(t *testing.T) {
			cfg := epochConfig(t, mode == "crypto-closed")
			s := createSpool(t, cfg)
			id := s.Identity()
			target := uint64(0)
			ctx := context.Background()
			want := ErrIdentity
			before := cloneState(s.state)
			switch mode {
			case "identity":
				id.CaptureEpoch = "foreign"
			case "frontier":
				target = 1
			case "cancel":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
				want = context.Canceled
			case "cleanup":
				s.cleanupErr = errors.New("cleanup")
				want = ErrCleanup
			case "orphan":
				s.orphans["owned"] = struct{}{}
				want = ErrCleanup
			case "uncertain":
				s.uncertain = true
				want = ErrUncertain
			case "closed":
				require.NoError(t, s.Close())
				want = ErrClosed
			case "crypto-closed":
				require.NoError(t, s.usage.Close())
				want = securestore.ErrUsageFault
			}
			require.ErrorIs(t, s.SealForRetirement(ctx, id, target), want)
			require.Equal(t, before, s.state)
		})
	}
	s := createSpool(t, testConfig(t))
	require.ErrorIs(t, s.ConfirmRetirement(s.Identity()), ErrRetirementPending)
}

func TestRetirementCheckpointStrictCompatibility(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.SealForRetirement(t.Context(), s.Identity(), 0))
	raw, err := json.Marshal(s.state)
	require.NoError(t, err)
	// Old checkpoints have no fields for retirement. Strict decoding cannot
	// silently discard the new durability contract even with a forged version.
	type oldState struct {
		OfflineProvenanceVersion                 uint32
		Version                                  uint32
		Identity                                 Identity
		LastSequence, AckedSequence, LossVersion uint64
		Records                                  []record
		Losses                                   []LossRange
		OriginIdentity                           *Identity
		EpochGeneration                          uint64
	}
	var old oldState
	require.Error(t, decodeJSON(raw, &old))
	for _, version := range []uint32{1, 2, 3} {
		bad := cloneState(s.state)
		bad.Version = version
		require.Error(t, s.validateState(bad))
	}
	bad := cloneState(s.state)
	bad.RetirementRequested = false
	bad.RetirementConfirmed = true
	require.Error(t, s.validateState(bad))
	bad = cloneState(s.state)
	bad.OfflineProvenanceVersion = 2
	require.Error(t, s.validateState(bad))
}

func TestRetirementConfirmationHealthAndIdentityAreAtomic(t *testing.T) {
	for _, mode := range []string{"identity", "cleanup", "orphan", "uncertain", "closed", "crypto-closed"} {
		t.Run(mode, func(t *testing.T) {
			cfg := epochConfig(t, mode == "crypto-closed")
			s := createSpool(t, cfg)
			id := s.Identity()
			require.NoError(t, s.SealForRetirement(t.Context(), id, 0))
			before := cloneState(s.state)
			want := ErrIdentity
			switch mode {
			case "identity":
				id.CaptureEpoch = "previous-epoch"
			case "cleanup":
				s.cleanupErr = errors.New("cleanup fault")
				want = ErrCleanup
			case "orphan":
				s.orphans["owned"] = struct{}{}
				want = ErrCleanup
			case "uncertain":
				s.uncertain = true
				want = ErrUncertain
			case "closed":
				require.NoError(t, s.Close())
				want = ErrClosed
			case "crypto-closed":
				require.NoError(t, s.usage.Close())
				want = securestore.ErrUsageFault
			}
			require.ErrorIs(t, s.ConfirmRetirement(id), want)
			require.Equal(t, before, s.state)
		})
	}
}

func TestRetirementConcurrentRetriesPublishOnce(t *testing.T) {
	s := createSpool(t, testConfig(t))
	id := s.Identity()
	replace := s.fs.replace
	publications := 0
	s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) { publications++; return replace(name, raw) }
	const callers = 8
	results := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() { results <- s.SealForRetirement(context.Background(), id, 0) }()
	}
	for i := 0; i < callers; i++ {
		require.NoError(t, <-results)
	}
	require.Equal(t, 1, publications)
	for i := 0; i < callers; i++ {
		go func() { results <- s.ConfirmRetirement(id) }()
	}
	for i := 0; i < callers; i++ {
		require.NoError(t, <-results)
	}
	require.Equal(t, 2, publications)
	require.True(t, s.Status().RetirementConfirmed)
}
