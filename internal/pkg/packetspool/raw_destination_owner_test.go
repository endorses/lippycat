package packetspool

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestRawDestinationOwnerChecksFullIdentityBeforeStateOrPublication(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprint(encrypted), func(t *testing.T) {
			cfg := epochConfig(t, encrypted)
			s := createSpool(t, cfg)
			current := s.Identity()
			require.NoError(t, s.CheckIdentity(current))
			for _, fault := range []string{"healthy", "blocked", "failed block", "uncertain", "closed"} {
				t.Run(fault, func(t *testing.T) {
					if fault == "blocked" {
						require.NoError(t, s.BlockDestinationForIdentity(current, destinationaccess.ReasonOperatorBlock))
					}
					if fault == "failed block" {
						replace := s.fs.replace
						s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
							return securestore.NotCommitted, errors.New("failed block")
						}
						require.Error(t, s.BlockDestinationForIdentity(current, destinationaccess.ReasonPermissionDenied))
						s.fs.replace = replace
						require.True(t, s.Status().DestinationAccessPending)
					}
					s.uncertain, s.closed = fault == "uncertain", fault == "closed"
					defer func() { s.uncertain, s.closed = false, false }()
					before, disk := cloneState(s.state), destinationAccessFiles(t, cfg.Directory)
					status := s.Status()
					mutations := 0
					replace := s.fs.replace
					s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
						mutations++
						return securestore.NotCommitted, errors.New("unexpected publication")
					}
					defer func() { s.fs.replace = replace }()
					for _, alter := range []func(*Identity){
						func(id *Identity) { id.SourceID = "retired" },
						func(id *Identity) { id.SessionID = "retired" },
						func(id *Identity) { id.CaptureEpoch = "retired" },
						func(id *Identity) { id.DestinationID = "retired" },
						func(id *Identity) { id.AckScope = Receiver },
						func(id *Identity) { id.Protection = "retired" },
					} {
						stale := current
						alter(&stale)
						require.ErrorIs(t, s.CheckIdentity(stale), ErrIdentity)
						require.ErrorIs(t, s.BlockDestinationForIdentity(stale, destinationaccess.ReasonAuthenticationRejected), ErrIdentity)
						require.ErrorIs(t, s.BlockDestinationForIdentityWithAdmission(stale, destinationaccess.ReasonAuthenticationRejected, func() { t.Error("stale owner stopped replacement production") }), ErrIdentity)
						require.ErrorIs(t, s.EnableDestinationAfterAuthentication(stale, status.DestinationAccess), ErrIdentity)
					}
					require.Zero(t, mutations)
					require.Equal(t, before, s.state)
					require.Equal(t, status, s.Status())
					require.Equal(t, disk, destinationAccessFiles(t, cfg.Directory))
					if fault == "closed" {
						require.ErrorIs(t, s.CheckIdentity(current), ErrClosed)
					} else if fault == "uncertain" {
						require.ErrorIs(t, s.CheckIdentity(current), ErrUncertain)
					} else {
						require.NoError(t, s.CheckIdentity(current), "access blocks still permit same-owner authentication")
					}
				})
			}
		})
	}
}

func TestRawDestinationOwnerAdmissionStopsBeforePublicationAndStorageFailure(t *testing.T) {
	for _, fault := range []string{"none", "not committed", "uncertain publication", "closed", "uncertain storage", "invalid reason"} {
		t.Run(fault, func(t *testing.T) {
			cfg := testConfig(t)
			s := createSpool(t, cfg)
			_, err := s.Enqueue(packet("preserved custody"))
			require.NoError(t, err)
			id := s.Identity()
			before := cloneState(s.state)
			disk := destinationAccessFiles(t, cfg.Directory)
			s.closed, s.uncertain = fault == "closed", fault == "uncertain storage"
			defer func() { s.closed, s.uncertain = false, false }()
			stops, publications := 0, 0
			replace := s.fs.replace
			s.fs.replace = func(name string, raw []byte) (securestore.Outcome, error) {
				publications++
				require.Equal(t, 1, stops, "local admission must stop before checkpoint publication")
				require.True(t, s.destinationBlockRequested)
				require.True(t, s.destinationBlockUncommitted)
				switch fault {
				case "not committed":
					return securestore.NotCommitted, errors.New("injected rejected checkpoint")
				case "uncertain publication":
					return securestore.Uncertain, errors.New("injected uncertain checkpoint")
				default:
					return replace(name, raw)
				}
			}
			defer func() { s.fs.replace = replace }()
			reason := destinationaccess.ReasonPermissionDenied
			if fault == "invalid reason" {
				reason = "unbounded remote explanation"
			}
			err = s.BlockDestinationForIdentityWithAdmission(id, reason, func() { stops++ })
			if fault == "none" {
				require.NoError(t, err)
				require.Equal(t, 1, publications)
				require.Equal(t, destinationaccess.Blocked, s.Status().DestinationAccess.Mode)
				require.False(t, s.Status().DestinationAccessPending)
			} else {
				require.Error(t, err)
				require.Equal(t, before, s.state)
				require.Equal(t, disk, destinationAccessFiles(t, cfg.Directory))
			}
			if fault == "invalid reason" {
				require.Zero(t, stops)
				require.Zero(t, publications)
			} else {
				require.Equal(t, 1, stops)
			}
			if fault == "not committed" || fault == "uncertain publication" {
				require.Equal(t, 1, publications)
				require.True(t, s.Status().DestinationAccessPending)
			}
			if fault == "closed" {
				require.ErrorIs(t, err, ErrClosed)
				require.Zero(t, publications)
			}
			if fault == "uncertain storage" || fault == "uncertain publication" {
				require.ErrorIs(t, err, ErrUncertain)
			}
			require.Equal(t, before.Records, s.state.Records)
			require.Equal(t, before.Losses, s.state.Losses)
			require.Equal(t, before.LastSequence, s.state.LastSequence)
		})
	}
}

func TestRawDestinationOwnerRetiredEpochCannotBlockReplacement(t *testing.T) {
	s := createSpool(t, testConfig(t))
	old := s.Identity()
	require.NoError(t, s.RotateCaptureEpoch(t.Context(), "replacement-epoch"))
	current := s.Identity()
	require.NotEqual(t, old, current)
	before := destinationAccessFiles(t, s.config.Directory)
	require.ErrorIs(t, s.BlockDestinationForIdentity(old, destinationaccess.ReasonPermissionDenied), ErrIdentity)
	require.ErrorIs(t, s.CheckIdentity(old), ErrIdentity)
	require.Equal(t, before, destinationAccessFiles(t, s.config.Directory))
	require.False(t, s.Status().DestinationAccessPresent)
	require.NoError(t, s.BlockDestinationForIdentity(current, destinationaccess.ReasonPermissionDenied))
	require.NoError(t, s.CheckIdentity(current))
	require.ErrorIs(t, s.AuthorizePayload(accessIdentity(current)), ErrDestinationBlocked)
}

func TestRawDestinationOwnerRetentionCommitsExactExpiryBeforeDeletion(t *testing.T) {
	for _, fault := range []string{"none", "not committed", "uncertain", "cleanup"} {
		t.Run(fault, func(t *testing.T) {
			cfg := testConfig(t)
			now := time.Unix(100, 0)
			cfg.Clock, cfg.MaxAge = func() time.Time { return now }, time.Second
			s := createSpool(t, cfg)
			_, err := s.Enqueue(packet("retained custody"))
			require.NoError(t, err)
			require.NoError(t, s.BlockDestinationForIdentity(s.Identity(), destinationaccess.ReasonOperatorBlock))
			access := s.Status().DestinationAccess
			before, disk := cloneState(s.state), destinationAccessFiles(t, cfg.Directory)
			now = now.Add(time.Second)
			result, err := s.Enqueue(packet("must not trigger maintenance"))
			require.ErrorIs(t, err, ErrDestinationBlocked)
			require.Equal(t, Result{}, result)
			require.Equal(t, before, s.state)
			require.Equal(t, disk, destinationAccessFiles(t, cfg.Directory))
			replace, remove := s.fs.replace, s.fs.remove
			if fault == "not committed" || fault == "uncertain" {
				s.fs.replace = func(string, []byte) (securestore.Outcome, error) {
					outcome := securestore.NotCommitted
					if fault == "uncertain" {
						outcome = securestore.Uncertain
					}
					return outcome, errors.New("injected expiry checkpoint failure")
				}
			}
			removals := 0
			s.fs.remove = func(name string) (securestore.Outcome, error) {
				removals++
				require.Empty(t, s.state.Records, "record deletion must follow checkpoint publication")
				require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "expired"}}, s.state.Losses)
				if fault == "cleanup" {
					return securestore.NotCommitted, errors.New("injected unlink failure")
				}
				return remove(name)
			}
			err = s.MaintainRetention()
			if fault == "not committed" || fault == "uncertain" {
				require.Error(t, err)
				require.Zero(t, removals)
				require.Equal(t, before, s.state)
				require.Equal(t, disk, destinationAccessFiles(t, cfg.Directory))
				if fault == "uncertain" {
					require.ErrorIs(t, err, ErrUncertain)
				}
			} else {
				if fault == "cleanup" {
					require.ErrorIs(t, err, ErrCleanup)
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, 1, removals)
				require.Empty(t, s.state.Records)
				require.Equal(t, []LossRange{{First: 1, Last: 1, Reason: "expired"}}, s.state.Losses)
			}
			require.Equal(t, access, s.Status().DestinationAccess)
			require.EqualValues(t, 1, s.Status().LastSequence)
			s.fs.replace, s.fs.remove = replace, remove
			if fault == "cleanup" {
				require.NoError(t, s.MaintainRetention())
				require.Empty(t, s.orphans)
			}
		})
	}
}

func TestRawDestinationOwnerRetentionCapacityPreservesCustody(t *testing.T) {
	cfg := testConfig(t)
	now := time.Unix(100, 0)
	cfg.Clock, cfg.MaxAge, cfg.MaxRecords, cfg.MaxLossRanges, cfg.Policy = func() time.Time { return now }, time.Second, 1, 1, DropNew
	s := createSpool(t, cfg)
	_, err := s.Enqueue(packet("retained"))
	require.NoError(t, err)
	_, err = s.Enqueue(packet("bounded omission"))
	require.NoError(t, err)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	before, disk := cloneState(s.state), destinationAccessFiles(t, cfg.Directory)
	now = now.Add(time.Second)
	require.ErrorIs(t, s.MaintainRetention(), ErrLossCapacity)
	require.Equal(t, before, s.state)
	require.Equal(t, disk, destinationAccessFiles(t, cfg.Directory))
}
