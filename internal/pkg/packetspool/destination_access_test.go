package packetspool

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"testing"
	"time"

	data "github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func accessIdentity(id Identity) *data.RawPacketIdentity {
	return &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
}

func TestDestinationAccessRestartCustodyAndStaleEnable(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			id := s.Identity()
			require.False(t, s.Status().DestinationAccessPresent)
			require.Equal(t, destinationaccess.Default(), s.Status().DestinationAccess)
			_, err := s.Enqueue(packet("pending receipt"))
			require.NoError(t, err)
			before := s.Status()
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			first := s.Status().DestinationAccess
			require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrDestinationBlocked)
			result, err := s.Enqueue(packet("not admitted"))
			require.ErrorIs(t, err, ErrDestinationBlocked)
			require.Equal(t, Result{}, result)
			require.Equal(t, before.LastSequence, s.Status().LastSequence)
			require.Equal(t, before.LogicalBytes, s.Status().LogicalBytes)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, first, s.Status().DestinationAccess)
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
			second := s.Status().DestinationAccess
			require.NotEqual(t, first.Generation, second.Generation)
			require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, first), destinationaccess.ErrStateChanged)
			wrong := id
			wrong.AckScope = Receiver
			require.ErrorIs(t, s.EnableDestinationAfterAuthentication(wrong, second), ErrIdentity)
			ack(t, s, 1) // Valid custody settlement stays live while blocked.
			require.Zero(t, s.Status().PendingRecords)
			require.NoError(t, s.EnableDestinationAfterAuthentication(id, second))
			require.NoError(t, s.AuthorizePayload(accessIdentity(id)))
			enabled := s.Status().DestinationAccess
			require.Equal(t, second.Generation, enabled.Generation)
			require.True(t, s.Status().DestinationAccessPresent)
			s = reopenEpochSpool(t, cfg, s)
			require.Equal(t, enabled, s.Status().DestinationAccess)
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonAuthenticationRejected))
			blocked := s.Status().DestinationAccess
			require.NoError(t, s.PrepareOfflineProvenance(1))
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.EqualValues(t, 1, s.OfflineProvenanceVersion())
			require.NoError(t, s.SealForRetirement(t.Context(), id, 1))
			require.True(t, s.Status().RetirementRequested)
			require.Equal(t, blocked, s.Status().DestinationAccess)
			s = reopenEpochSpool(t, cfg, s)
			require.True(t, s.Status().RetirementRequested)
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.NoError(t, s.ConfirmRetirement(id))
			require.True(t, s.Status().RetirementConfirmed)
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.NoError(t, s.RotateCaptureEpoch(t.Context(), "next-access-epoch"))
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.EqualValues(t, 1, s.OfflineProvenanceVersion())
			require.False(t, s.Status().RetirementRequested)
			require.False(t, s.Status().RetirementConfirmed)
			require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, blocked), ErrIdentity)
			require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrIdentity)
			require.ErrorIs(t, s.AuthorizePayload(accessIdentity(s.Identity())), ErrDestinationBlocked)
			require.NoError(t, s.EnableDestinationAfterAuthentication(s.Identity(), blocked))
			require.NoError(t, s.validateState(s.state))
		})
	}
}

func TestDestinationAccessBlockedExpiryRetainsExactLoss(t *testing.T) {
	cfg := testConfig(t)
	now := time.Unix(100, 0)
	cfg.Clock = func() time.Time { return now }
	cfg.MaxAge = time.Second
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("expires"))
	require.NoError(t, err)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	access := s.Status().DestinationAccess
	now = now.Add(time.Second)
	losses, err := s.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "expired"}}, losses.Ranges)
	require.Zero(t, s.Status().PendingRecords)
	require.Equal(t, access, s.Status().DestinationAccess)
	confirm(t, s, losses)
	require.Zero(t, s.Status().PendingLosses)
	require.Equal(t, uint64(1), s.Status().AckedSequence)
}

func TestDestinationAccessPublicationOutcomes(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, operation := range []string{"block", "enable"} {
			for _, fault := range []string{"before", "uncertain-old", "uncertain-new", "committed-error"} {
				t.Run(fmt.Sprintf("%t/%s/%s", encrypted, operation, fault), func(t *testing.T) {
					cfg := epochConfig(t, encrypted)
					s := createSpool(t, cfg)
					id := s.Identity()
					_, err := s.Enqueue(packet("custody"))
					require.NoError(t, err)
					if operation == "enable" {
						require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
					}
					expected := s.Status().DestinationAccess
					before := cloneState(s.state)
					replace := s.fs.replace
					injected := errors.New("access publication fault")
					s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
						require.Equal(t, stateName, name)
						switch fault {
						case "before":
							return securestore.NotCommitted, injected
						case "uncertain-old":
							return securestore.Uncertain, injected
						case "uncertain-new":
							out, e := replace(name, raw)
							require.NoError(t, e)
							require.Equal(t, securestore.Committed, out)
							return securestore.Uncertain, injected
						default:
							out, e := replace(name, raw)
							return out, errors.Join(e, injected)
						}
					}
					apply := func() error {
						if operation == "block" {
							return s.BlockDestination(destinationaccess.ReasonPermissionDenied)
						}
						return s.EnableDestinationAfterAuthentication(id, expected)
					}
					err = apply()
					require.ErrorIs(t, err, injected)
					want := securestore.NotCommitted
					if fault == "committed-error" {
						want = securestore.Committed
					} else if fault == "uncertain-old" || fault == "uncertain-new" {
						want = securestore.Uncertain
					}
					require.Equal(t, want, securestore.OutcomeOf(err))
					if want == securestore.NotCommitted {
						require.Equal(t, before, s.state)
					}
					if operation == "block" && want == securestore.NotCommitted {
						require.True(t, s.Status().DestinationAccessPending)
						require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrDestinationBlocked)
						result, rejected := s.Enqueue(packet("blocked despite failed publication"))
						require.ErrorIs(t, rejected, ErrDestinationBlocked)
						require.Equal(t, Result{}, result)
						require.Equal(t, before, s.state)
					}
					if want == securestore.Uncertain {
						require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrUncertain)
						require.ErrorIs(t, apply(), ErrUncertain)
					}
					s = reopenEpochSpool(t, cfg, s)
					published := fault == "uncertain-new" || fault == "committed-error"
					if !published {
						require.Equal(t, expected, s.Status().DestinationAccess)
					} else if operation == "enable" {
						require.Equal(t, destinationaccess.Enabled, s.Status().DestinationAccess.Mode)
					} else {
						require.Equal(t, destinationaccess.Blocked, s.Status().DestinationAccess.Mode)
					}
					require.Equal(t, before.Records, s.state.Records)
					require.Equal(t, before.Losses, s.state.Losses)
					require.Equal(t, before.LastSequence, s.state.LastSequence)
					require.True(t, s.Contains(1))
				})
			}
		}
	}
}

func TestDestinationAccessExtensionValidationCloneAndOlderReader(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	before := *s.state.DestinationAccess
	cloned := cloneState(s.state)
	cloned.DestinationAccess.Mode = "invalid"
	require.Equal(t, before, *s.state.DestinationAccess)
	require.Error(t, s.validateState(cloned))
	for _, mutate := range []func(*destinationaccess.State){func(a *destinationaccess.State) { a.Version++ }, func(a *destinationaccess.State) { a.Generation = "" }, func(a *destinationaccess.State) { a.Reason = "unbounded arbitrary reason" }} {
		next := cloneState(s.state)
		mutate(next.DestinationAccess)
		require.Error(t, s.validateState(next))
	}
	raw, err := json.Marshal(s.state)
	require.NoError(t, err)
	// Model the previous strict checkpoint reader with its complete known fields.
	type oldState struct {
		OfflineProvenanceVersion                 uint32
		Version                                  uint32
		RetirementRequested, RetirementConfirmed bool
		Identity                                 Identity
		LastSequence, AckedSequence, LossVersion uint64
		Records                                  []record
		Losses                                   []LossRange
		OriginIdentity                           *Identity
		EpochGeneration                          uint64
	}
	// decodeJSON is the same strict decoder used by the pre-extension reader.
	require.ErrorContains(t, decodeJSON(raw, new(oldState)), "DestinationAccess")
	legacy := cloneState(s.state)
	legacy.DestinationAccess = nil
	legacyRaw, err := json.Marshal(legacy)
	require.NoError(t, err)
	require.NoError(t, decodeJSON(legacyRaw, new(oldState)), "baseline must decode; the extension specifically provides the downgrade fence")
	require.ErrorIs(t, s.AuthorizePayload(nil), ErrIdentity)
}

func destinationAccessFiles(t *testing.T, directory string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		name, e := filepath.Rel(directory, path)
		if e != nil {
			return e
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		files[name] = string(raw)
		return nil
	}))
	return files
}

func TestDestinationAccessMalformedRecoveryPreservesDisk(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, kind := range []string{"version", "mode", "reason", "generation", "enabled-reason", "unknown-field"} {
			t.Run(fmt.Sprintf("%t/%s", encrypted, kind), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				_, err := s.Enqueue(packet("custody before malformed extension"))
				require.NoError(t, err)
				require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
				next := cloneState(s.state)
				switch kind {
				case "version":
					next.DestinationAccess.Version++
				case "mode":
					next.DestinationAccess.Mode = "unknown"
				case "reason":
					next.DestinationAccess.Reason = "server-controlled explanation"
				case "generation":
					next.DestinationAccess.Generation = "ABC"
				case "enabled-reason":
					next.DestinationAccess.Mode = destinationaccess.Enabled
				}
				raw, err := json.Marshal(next)
				require.NoError(t, err)
				if kind == "unknown-field" {
					var object map[string]json.RawMessage
					require.NoError(t, json.Unmarshal(raw, &object))
					var access map[string]any
					require.NoError(t, json.Unmarshal(object["DestinationAccess"], &access))
					access["extra"] = true
					object["DestinationAccess"], err = json.Marshal(access)
					require.NoError(t, err)
					raw, err = json.Marshal(object)
					require.NoError(t, err)
				}
				// Protect deliberately malformed plaintext using the real store framing and
				// encryption, so Open reaches extension decoding rather than a checksum fault.
				encoded, err := s.protect(stateName, raw, false)
				require.NoError(t, err)
				outcome, err := s.fs.replace(stateName, encoded)
				require.NoError(t, err)
				require.Equal(t, securestore.Committed, outcome)
				require.NoError(t, s.Close())
				require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, "preserve-orphan"), []byte("do not collect before rejecting extension"), 0600))
				before := destinationAccessFiles(t, cfg.Directory)
				reopened, err := Open(cfg)
				require.Error(t, err)
				require.Nil(t, reopened)
				require.NotContains(t, err.Error(), "server-controlled explanation")
				require.Equal(t, before, destinationAccessFiles(t, cfg.Directory))
			})
		}
	}
}

func TestDestinationAccessFullIdentityAndBlockedAdmissionAreObservational(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			now := time.Unix(1000, 0)
			cfg.Clock = func() time.Time { return now }
			cfg.MaxAge = time.Second
			s := createSpool(t, cfg)
			id := s.Identity()
			original, err := s.Enqueue(packet("will expire only through explicit custody operations"))
			require.NoError(t, err)
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			expected := s.Status().DestinationAccess
			before := cloneState(s.state)
			diskBefore := destinationAccessFiles(t, cfg.Directory)
			for _, alter := range []func(*Identity){
				func(id *Identity) { id.SourceID = "other" }, func(id *Identity) { id.SessionID = "other" }, func(id *Identity) { id.CaptureEpoch = "other" }, func(id *Identity) { id.DestinationID = "other" }, func(id *Identity) { id.AckScope = Receiver }, func(id *Identity) {
					if id.Protection == Private {
						id.Protection = Encrypted
					} else {
						id.Protection = Private
					}
				},
			} {
				wrong := id
				alter(&wrong)
				require.ErrorIs(t, s.EnableDestinationAfterAuthentication(wrong, expected), ErrIdentity)
				if wrong.Protection == id.Protection {
					require.ErrorIs(t, s.AuthorizePayload(accessIdentity(wrong)), ErrIdentity)
				}
				require.Equal(t, before, s.state)
			}
			now = now.Add(2 * time.Second)
			for _, input := range []*data.PacketBatch{nil, packet("new"), {HunterId: "wrong", Packets: packet("wrong").Packets}, packet(string(make([]byte, int(s.config.MaxRecordBytes)+1)))} {
				var saved *data.PacketBatch
				if input != nil {
					saved = proto.Clone(input).(*data.PacketBatch)
				}
				result, err := s.Enqueue(input)
				require.ErrorIs(t, err, ErrDestinationBlocked)
				require.Equal(t, Result{}, result)
				require.True(t, proto.Equal(saved, input))
				require.Equal(t, before, s.state)
			}
			require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrDestinationBlocked)
			require.Equal(t, before, s.state)
			require.Equal(t, diskBefore, destinationAccessFiles(t, cfg.Directory))
			require.Equal(t, original.Sequence, s.Status().LastSequence)
			require.Zero(t, s.Status().PendingLosses)
			// Snapshots are detached values, never an enable capability or state mutation.
			snapshot := s.Status()
			snapshot.DestinationAccess.Mode = destinationaccess.Enabled
			require.Equal(t, expected, s.Status().DestinationAccess)
			losses, err := s.PendingLosses()
			require.NoError(t, err)
			require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "expired"}}, losses.Ranges)
			require.Equal(t, expected, s.Status().DestinationAccess)
			confirm(t, s, losses)
			require.EqualValues(t, 1, s.Status().AckedSequence)
		})
	}
}

func TestFailedReblockCannotReleaseEarlierAuthentication(t *testing.T) {
	s := createSpool(t, testConfig(t))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	earlier := s.Status().DestinationAccess
	replace := s.fs.replace
	s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
		return securestore.NotCommitted, errors.New("reblock publication refused")
	}
	require.Error(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	require.True(t, s.Status().DestinationAccessPending)
	require.Equal(t, earlier, s.Status().DestinationAccess, "only committed state is reported as durable")
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(s.Identity(), earlier), destinationaccess.ErrStateChanged)
	require.ErrorIs(t, s.AuthorizePayload(accessIdentity(s.Identity())), ErrDestinationBlocked)
	s.fs.replace = replace
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	current := s.Status().DestinationAccess
	require.False(t, s.Status().DestinationAccessPending)
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(s.Identity(), earlier), destinationaccess.ErrStateChanged)
	require.NoError(t, s.EnableDestinationAfterAuthentication(s.Identity(), current))
	require.False(t, s.Status().DestinationAccessPending)
	require.NoError(t, s.AuthorizePayload(accessIdentity(s.Identity())))
}
