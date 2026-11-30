package packetspool

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPurgePreservesOwnerReceiptsAndExistingLossConfirmations(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, blocked := range []bool{false, true} {
			t.Run(fmt.Sprintf("encrypted=%t/blocked=%t", encrypted, blocked), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				cfg.MaxRecords, cfg.Policy = 1, DropNew
				s := createSpool(t, cfg)
				id := s.Identity()
				_, err := s.Enqueue(packet("retained"))
				require.NoError(t, err)
				_, err = s.Enqueue(packet("confirmed prior omission"))
				require.NoError(t, err)
				prior, err := s.PendingLosses()
				require.NoError(t, err)
				confirm(t, s, prior)
				_, err = s.Enqueue(packet("unconfirmed prior omission"))
				require.NoError(t, err)
				require.NoError(t, s.SealForRetirement(t.Context(), id, 3))
				if blocked {
					require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
				}
				before := cloneState(s.state)
				access := s.Status().DestinationAccess
				require.NoError(t, s.PurgeForIdentity(id, access, 3))
				status := s.Status()
				require.Equal(t, id, status.Identity)
				require.EqualValues(t, 3, status.LastSequence)
				require.Zero(t, status.AckedSequence)
				require.True(t, status.RetirementRequested)
				require.False(t, status.RetirementConfirmed)
				require.Zero(t, status.PendingRecords)
				require.Zero(t, status.LogicalBytes)
				require.Equal(t, before.LossVersion+1, status.DroppedRecords)
				require.Equal(t, destinationaccess.Blocked, status.DestinationAccess.Mode)
				require.Equal(t, destinationaccess.ReasonOperatorBlock, status.DestinationAccess.Reason)
				require.NotEqual(t, access.Generation, status.DestinationAccess.Generation)
				require.False(t, status.DestinationAccessPending)
				require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "purged"}, {First: 2, Last: 2, Reason: "exhausted", Confirmed: true}, {First: 3, Last: 3, Reason: "exhausted"}}, s.state.Losses)
				require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, access), destinationaccess.ErrStateChanged)
				_, err = s.Enqueue(packet("not admitted after purge"))
				require.ErrorIs(t, err, ErrDestinationBlocked)
				require.NoFileExists(t, filepath.Join(cfg.Directory, recordName(1)))
				s = reopenEpochSpool(t, cfg, s)
				require.Equal(t, status.DestinationAccess, s.Status().DestinationAccess)
				require.Equal(t, id, s.Identity())
				require.Equal(t, before.LossVersion+1, s.Status().DroppedRecords)
				require.ErrorIs(t, s.Ack(id.SourceID, id.SessionID, id.DestinationID, id.AckScope, 3), ErrReceipt)
				confirm(t, s, prior) // An older receipt cannot confirm the new purge.
				require.Zero(t, s.Status().AckedSequence)
				losses, err := s.PendingLosses()
				require.NoError(t, err)
				require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "purged"}, {First: 3, Last: 3, Reason: "exhausted"}}, losses.Ranges)
				confirm(t, s, losses)
				require.EqualValues(t, 3, s.Status().AckedSequence)
				ack(t, s, 3)
				require.NoError(t, s.ConfirmRetirement(id))
				require.Equal(t, status.DestinationAccess, s.Status().DestinationAccess)
			})
		}
	}
}

func TestPurgeEmptyStoreStillFencesEarlierEnable(t *testing.T) {
	s := createSpool(t, testConfig(t))
	id := s.Identity()
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	old := s.Status().DestinationAccess
	for range 2 {
		before := s.Status()
		require.NoError(t, s.PurgeForIdentity(id, before.DestinationAccess, 0))
		after := s.Status()
		require.NotEqual(t, before.DestinationAccess.Generation, after.DestinationAccess.Generation)
		require.Equal(t, before.DroppedRecords, after.DroppedRecords)
		require.Zero(t, after.LastSequence)
		require.Empty(t, s.state.Losses)
		require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, old), destinationaccess.ErrStateChanged)
	}
}

func TestPurgeCASPrecedesFaultsAndEveryMutation(t *testing.T) {
	for _, fault := range []string{"healthy", "closed", "uncertain", "failed block", "cleanup"} {
		t.Run(fault, func(t *testing.T) {
			s := createSpool(t, testConfig(t))
			_, err := s.Enqueue(packet("custody"))
			require.NoError(t, err)
			if fault == "failed block" {
				replace := s.fs.replace
				s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
					return securestore.NotCommitted, errors.New("failed block")
				}
				require.Error(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
				s.fs.replace = replace
			}
			if fault == "cleanup" {
				s.orphans["must-not-remove"] = struct{}{}
				s.cleanupErr = errors.New("pending cleanup")
			}
			s.closed, s.uncertain = fault == "closed", fault == "uncertain"
			defer func() { s.closed, s.uncertain = false, false }()
			before, status, disk := cloneState(s.state), s.Status(), destinationAccessFiles(t, s.config.Directory)
			mutations := 0
			s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
				mutations++
				return securestore.NotCommitted, errors.New("unexpected checkpoint")
			}
			s.fs.remove = func(string) (securestore.Outcome, error) {
				mutations++
				return securestore.NotCommitted, errors.New("unexpected cleanup")
			}
			for _, alter := range []func(*Identity){func(id *Identity) { id.SourceID += "other" }, func(id *Identity) { id.SessionID += "other" }, func(id *Identity) { id.CaptureEpoch += "other" }, func(id *Identity) { id.DestinationID += "other" }, func(id *Identity) { id.AckScope = Receiver }, func(id *Identity) { id.Protection = Encrypted }} {
				id := before.Identity
				alter(&id)
				require.ErrorIs(t, s.PurgeForIdentity(id, status.DestinationAccess, 1), ErrIdentity)
			}
			wrong := status.DestinationAccess
			wrong.Generation = "stale"
			require.ErrorIs(t, s.PurgeForIdentity(before.Identity, wrong, 1), destinationaccess.ErrStateChanged)
			require.ErrorIs(t, s.PurgeForIdentity(before.Identity, status.DestinationAccess, 0), destinationaccess.ErrStateChanged)
			require.Zero(t, mutations)
			require.Equal(t, before, s.state)
			require.Equal(t, status, s.Status())
			require.Equal(t, disk, destinationAccessFiles(t, s.config.Directory))
		})
	}
}

func TestPurgePublicationOutcomesPreserveCustodyUntilCommitted(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, fault := range []string{"not committed", "uncertain old", "uncertain new", "committed error"} {
			t.Run(fmt.Sprintf("encrypted=%t/%s", encrypted, fault), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				_, err := s.Enqueue(packet("must survive failed purge"))
				require.NoError(t, err)
				require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
				id, access, before := s.Identity(), s.Status().DestinationAccess, cloneState(s.state)
				payloadPath := filepath.Join(cfg.Directory, recordName(1))
				payload, err := os.ReadFile(payloadPath)
				require.NoError(t, err)
				orphan := recordName(99)
				orphanBatch := packet("pre-existing orphan")
				orphanBatch.HunterId, orphanBatch.ProducerSessionId, orphanBatch.CaptureEpoch, orphanBatch.Sequence = id.SourceID, id.SessionID, id.CaptureEpoch, 99
				orphanPayload, err := proto.Marshal(orphanBatch)
				require.NoError(t, err)
				orphanEncoded, err := s.protect(orphan, orphanPayload, true)
				require.NoError(t, err)
				outcome, err := s.fs.create(orphan, orphanEncoded)
				require.NoError(t, err)
				require.Equal(t, securestore.Committed, outcome)
				s.orphans[orphan] = struct{}{}
				replace, remove := s.fs.replace, s.fs.remove
				injected := errors.New("purge checkpoint failure")
				s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
					require.Equal(t, stateName, name)
					require.True(t, s.destinationBlockRequested)
					require.True(t, s.destinationBlockUncommitted)
					require.Equal(t, before, s.state)
					require.FileExists(t, payloadPath)
					switch fault {
					case "not committed":
						return securestore.NotCommitted, injected
					case "uncertain old":
						return securestore.Uncertain, injected
					case "uncertain new":
						out, err := replace(name, raw)
						require.NoError(t, err)
						require.Equal(t, securestore.Committed, out)
						return securestore.Uncertain, injected
					default:
						out, err := replace(name, raw)
						return out, errors.Join(err, injected)
					}
				}
				removals := 0
				s.fs.remove = func(name string) (securestore.Outcome, error) {
					removals++
					require.Empty(t, s.state.Records)
					require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "purged"}}, s.state.Losses)
					require.NotEqual(t, access.Generation, s.destinationAccess().Generation)
					return remove(name)
				}
				err = s.PurgeForIdentity(id, access, 1)
				require.ErrorIs(t, err, injected)
				wantOutcome := securestore.NotCommitted
				if fault == "committed error" {
					wantOutcome = securestore.Committed
				} else if fault != "not committed" {
					wantOutcome = securestore.Uncertain
				}
				require.Equal(t, wantOutcome, securestore.OutcomeOf(err))
				if wantOutcome == securestore.Uncertain {
					require.Nil(t, s.Status().LossProducts, "an uncertain checkpoint cannot report either total")
				} else if wantOutcome == securestore.Committed {
					require.EqualValues(t, 1, s.Status().LossProducts.Purged)
				} else {
					require.Zero(t, s.Status().LossProducts.Purged)
				}
				if wantOutcome == securestore.Committed {
					require.Equal(t, 2, removals)
					require.False(t, s.Status().DestinationAccessPending)
					require.EqualValues(t, 1, s.Status().DroppedRecords)
				} else {
					require.Zero(t, removals)
					require.Equal(t, before, s.state)
					require.True(t, s.Status().DestinationAccessPending)
					require.FileExists(t, filepath.Join(cfg.Directory, orphan))
					after, err := os.ReadFile(payloadPath)
					require.NoError(t, err)
					require.Equal(t, payload, after)
					if wantOutcome == securestore.NotCommitted {
						require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrDestinationBlocked)
						require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, access), ErrCleanup)
					} else {
						require.ErrorIs(t, s.MaintainRetention(), ErrUncertain)
						require.ErrorIs(t, s.PurgeForIdentity(id, access, 1), ErrUncertain)
					}
				}
				s.fs.replace, s.fs.remove = replace, remove
				s = reopenEpochSpool(t, cfg, s)
				require.Equal(t, id, s.Identity())
				require.EqualValues(t, 1, s.Status().LastSequence)
				require.Zero(t, s.Status().AckedSequence)
				published := fault == "uncertain new" || fault == "committed error"
				if published {
					require.Empty(t, s.state.Records)
					require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "purged"}}, s.state.Losses)
					require.NotEqual(t, access.Generation, s.Status().DestinationAccess.Generation)
					require.NoFileExists(t, payloadPath)
				} else {
					require.Equal(t, before, s.state)
					after, err := os.ReadFile(payloadPath)
					require.NoError(t, err)
					require.Equal(t, payload, after)
					require.NoError(t, s.PurgeForIdentity(id, access, 1))
				}
				lossVersion := s.Status().DroppedRecords
				require.EqualValues(t, 1, lossVersion)
				require.NoError(t, s.PurgeForIdentity(id, s.Status().DestinationAccess, 1))
				require.Equal(t, lossVersion, s.Status().DroppedRecords, "retry cannot count retired payload twice")
				require.EqualValues(t, 1, s.Status().LossProducts.Purged)
			})
		}
	}
}

func TestPurgeCleanupFailuresRetainCommittedLossAndRetry(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for _, fault := range []string{"unlink", "directory sync"} {
			t.Run(fmt.Sprintf("encrypted=%t/%s", encrypted, fault), func(t *testing.T) {
				cfg := epochConfig(t, encrypted)
				s := createSpool(t, cfg)
				_, err := s.Enqueue(packet("purged after checkpoint"))
				require.NoError(t, err)
				id, access := s.Identity(), s.Status().DestinationAccess
				remove := s.fs.remove
				injected := errors.New("physical cleanup failure")
				s.fs.remove = func(name string) (securestore.Outcome, error) {
					require.Empty(t, s.state.Records)
					require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "purged"}}, s.state.Losses)
					if fault == "directory sync" {
						out, err := remove(name)
						require.NoError(t, err)
						require.Equal(t, securestore.Committed, out)
						return securestore.Uncertain, injected
					}
					return securestore.NotCommitted, injected
				}
				err = s.PurgeForIdentity(id, access, 1)
				require.ErrorIs(t, err, injected)
				require.ErrorIs(t, err, ErrCleanup)
				require.Equal(t, securestore.Committed, securestore.OutcomeOf(err))
				require.False(t, s.Status().DurabilityUncertain)
				require.False(t, s.Status().DestinationAccessPending)
				require.EqualValues(t, 1, s.Status().DroppedRecords)
				require.Contains(t, s.orphans, recordName(1))
				purged := s.Status().DestinationAccess
				require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, access), ErrCleanup)
				s.fs.remove = remove
				if fault == "unlink" {
					require.NoError(t, s.MaintainRetention())
					require.Empty(t, s.orphans)
				}
				s = reopenEpochSpool(t, cfg, s)
				require.Equal(t, purged, s.Status().DestinationAccess)
				require.EqualValues(t, 1, s.Status().DroppedRecords)
				require.NoFileExists(t, filepath.Join(cfg.Directory, recordName(1)))
				require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, access), destinationaccess.ErrStateChanged)
				require.NoError(t, s.PurgeForIdentity(id, purged, 1))
				require.EqualValues(t, 1, s.Status().DroppedRecords)
				losses, err := s.PendingLosses()
				require.NoError(t, err)
				confirm(t, s, losses)
				require.EqualValues(t, 1, s.Status().AckedSequence)
			})
		}
	}
}

func TestPurgeChecksFinalNormalizedLossCapacity(t *testing.T) {
	cfg := testConfig(t)
	cfg.MaxLossRanges = 2
	s := createSpool(t, cfg)
	for range 6 {
		_, err := s.Enqueue(packet("retained coverage"))
		require.NoError(t, err)
	}
	// A valid historical checkpoint can have separate purged ranges around
	// retained payload. Adding record 1 alone would temporarily create a third
	// range; adding all retained records produces just one exact range.
	old := cloneState(s.state)
	next := cloneState(old)
	next.Records = []record{old.Records[0], old.Records[1], old.Records[3], old.Records[5]}
	next.Losses = []LossRange{{First: 3, Last: 3, Reason: "purged"}, {First: 5, Last: 5, Reason: "purged"}}
	next.LossVersion = 2
	require.NoError(t, s.commitMetadata(next, "historical purge coverage fixture"))
	s.retired(old, next)
	require.NoError(t, s.cleanup())
	prior := coverage(s.state)
	require.NoError(t, s.PurgeForIdentity(s.Identity(), s.Status().DestinationAccess, 6))
	require.Equal(t, []LossRange{{First: 1, Last: 6, Reason: "purged"}}, s.state.Losses)
	require.EqualValues(t, 6, s.Status().DroppedRecords)
	// The older signed coverage acknowledges only its exact prior intervals,
	// never the newly merged payload losses. Splitting requires enough metadata.
	s.config.MaxLossRanges = 6
	confirm(t, s, prior)
	require.Equal(t, []LossRange{{First: 1, Last: 2, Reason: "purged"}, {First: 3, Last: 3, Reason: "purged", Confirmed: true}, {First: 4, Last: 4, Reason: "purged"}, {First: 5, Last: 5, Reason: "purged", Confirmed: true}, {First: 6, Last: 6, Reason: "purged"}}, s.state.Losses)
	require.Zero(t, s.Status().AckedSequence)
}

func TestPurgeCapacityAndCounterOverflowKeepEveryRecord(t *testing.T) {
	for _, fault := range []string{"capacity", "counter overflow"} {
		t.Run(fault, func(t *testing.T) {
			cfg := testConfig(t)
			if fault == "capacity" {
				cfg.MaxRecords, cfg.MaxLossRanges, cfg.Policy = 1, 1, DropNew
			}
			s := createSpool(t, cfg)
			_, err := s.Enqueue(packet("retained"))
			require.NoError(t, err)
			_, err = s.Enqueue(packet("another assignment"))
			require.NoError(t, err)
			if fault == "counter overflow" {
				next := cloneState(s.state)
				next.LossVersion = math.MaxUint64 - 1
				require.NoError(t, s.commitMetadata(next, "nearly exhausted loss counter fixture"))
			}
			before, disk := cloneState(s.state), destinationAccessFiles(t, cfg.Directory)
			id, access := s.Identity(), s.Status().DestinationAccess
			err = s.PurgeForIdentity(id, access, 2)
			if fault == "capacity" {
				require.ErrorIs(t, err, ErrLossCapacity)
			} else {
				require.ErrorContains(t, err, "loss version exhausted")
			}
			require.Equal(t, before, s.state)
			require.Equal(t, disk, destinationAccessFiles(t, cfg.Directory))
			require.True(t, s.Status().DestinationAccessPending)
			require.ErrorIs(t, s.AuthorizePayload(accessIdentity(id)), ErrDestinationBlocked)
			require.ErrorIs(t, s.EnableDestinationAfterAuthentication(id, access), destinationaccess.ErrStateChanged)
			for _, r := range before.Records {
				require.FileExists(t, filepath.Join(cfg.Directory, recordName(r.Sequence)))
			}
			if fault == "capacity" {
				// A new configured bound permits retry without inventing an
				// acknowledgement or recounting the existing exhausted loss.
				s.config.MaxLossRanges = 2
				require.NoError(t, s.PurgeForIdentity(id, access, 2))
				require.EqualValues(t, 2, s.Status().DroppedRecords)
				require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "purged"}, {First: 2, Last: 2, Reason: "exhausted"}}, s.state.Losses)
			}
		})
	}
}
