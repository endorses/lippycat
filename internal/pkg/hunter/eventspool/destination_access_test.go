package eventspool

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestEventDestinationAccessRestartReceiptAndSessionReset(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	policy := boundPolicy("session")
	require.NoError(t, s.BindSessionPolicy(policy))
	require.Equal(t, destinationaccess.Default(), s.Status().DestinationAccess)
	require.False(t, s.Status().DestinationAccessPresent)
	_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
	require.NoError(t, err)
	require.NoError(t, s.MarkOffered("hunter", "session", 1))
	retained := proto.Clone(s.Batches()[0]).(*eventsv1.ProtocolEventBatch)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	first := s.Status().DestinationAccess
	require.True(t, s.Status().DestinationAccessPresent)
	require.False(t, s.Status().DestinationAccessPending)
	require.NoError(t, s.Close())
	s, err = Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.Equal(t, first, s.Status().DestinationAccess)
	require.True(t, proto.Equal(retained, s.Batches()[0]))
	before := snapshotSpoolFiles(t, cfg.Directory)
	result, err := s.Enqueue(batch("hunter", "session", 2, 3, 3))
	require.ErrorIs(t, err, ErrDestinationBlocked)
	require.Equal(t, EnqueueResult{}, result)
	require.ErrorIs(t, s.MarkOffered("hunter", "session", 1), ErrDestinationBlocked, "a previously offered batch must not bypass the final admission gate")
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	second := s.Status().DestinationAccess
	require.NotEqual(t, first.Generation, second.Generation)
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, first), destinationaccess.ErrStateChanged)
	for _, change := range []func(*SessionPolicy){
		func(p *SessionPolicy) { p.Version = 1; p.DestinationID = ""; p.AuthoritySPKIFingerprint = "" },
		func(p *SessionPolicy) { p.DestinationID = "receiver-b" },
		func(p *SessionPolicy) { p.AuthoritySPKIFingerprint = strings.Repeat("cd", 32) },
		func(p *SessionPolicy) { p.SourceNodeID = "another-hunter" },
		func(p *SessionPolicy) { p.ProducerSessionID = "another-session" },
		func(p *SessionPolicy) { p.DeliveryProfile = "memory_only" },
		func(p *SessionPolicy) { p.IncludeHTTPHeaders = true },
		func(p *SessionPolicy) { p.SemanticRevision++ },
		func(p *SessionPolicy) { p.AnalysisFingerprint = "another-analysis" },
	} {
		wrong := policy
		change(&wrong)
		before := snapshotSpoolFiles(t, cfg.Directory)
		require.Error(t, s.EnableDestinationAfterAuthentication(wrong, second))
		require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		require.Equal(t, second, s.Status().DestinationAccess)
	}
	// A valid receipt for payload admitted before the block may still settle custody.
	require.NoError(t, s.AckOffered("hunter", "session", 1))
	require.Empty(t, s.Batches())
	next := boundPolicy("next")
	require.NoError(t, s.ResetSession(next))
	require.Equal(t, second, s.Status().DestinationAccess)
	require.Error(t, s.EnableDestinationAfterAuthentication(policy, second))
	require.NoError(t, s.Recover())
	require.Equal(t, second, s.Status().DestinationAccess)
	require.NoError(t, s.EnableDestinationAfterAuthentication(next, second))
	enabled := s.Status().DestinationAccess
	require.Equal(t, destinationaccess.Enabled, enabled.Mode)
	require.Equal(t, second.Generation, enabled.Generation)
	require.True(t, s.Status().DestinationAccessPresent, "enable must not erase the downgrade fence")
	require.NoError(t, s.Close())
	s, err = Open(cfg)
	require.NoError(t, err)
	require.Equal(t, enabled, s.Status().DestinationAccess)
	_, err = s.Enqueue(batch("hunter", "next", 1, 1, 1))
	require.NoError(t, err)
}

func TestEventDestinationAccessFailedReblockCannotReleaseEarlierAuthentication(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	policy := boundPolicy("session")
	require.NoError(t, s.BindSessionPolicy(policy))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	prior := s.Status().DestinationAccess
	before := snapshotSpoolFiles(t, cfg.Directory)
	fs := defaultFS()
	fs.openFile = func(string, int, os.FileMode) (spoolFile, error) {
		return nil, errors.New("injected known failed reblock")
	}
	s.fs = fs
	require.ErrorContains(t, s.BlockDestination(destinationaccess.ReasonAuthenticationRejected), "known failed reblock")
	require.False(t, s.Status().DurabilityUncertain)
	require.True(t, s.Status().DestinationAccessPending)
	require.Equal(t, prior, s.Status().DestinationAccess)
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, prior), destinationaccess.ErrStateChanged)
	_, err = s.Enqueue(batch("hunter", "session", 1, 1, 1))
	require.ErrorIs(t, err, ErrDestinationBlocked)
	s.fs = defaultFS()
	require.NoError(t, s.Recover())
	require.True(t, s.Status().DestinationAccessPending, "recovery must not discard an unresolved local block request")
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, prior), destinationaccess.ErrStateChanged)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonAuthenticationRejected))
	current := s.Status().DestinationAccess
	require.NotEqual(t, prior.Generation, current.Generation)
	require.False(t, s.Status().DestinationAccessPending)
	require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, prior), destinationaccess.ErrStateChanged)
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, current))
}

func TestEventDestinationAccessLossOfferCannotAdmitEarlierBlockedPayload(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	policy := boundPolicy("session")
	require.NoError(t, s.BindSessionPolicy(policy))
	payload := batch("hunter", "session", 1, 1, 1)
	carrier := batch("hunter", "session", 2, 0, 0)
	carrier.Stats = &eventsv1.EventBatchStats{Losses: ownRangeLoss(batch("hunter", "session", 2, 2, 2))}
	_, err = s.Enqueue(payload)
	require.NoError(t, err)
	_, err = s.Enqueue(carrier)
	require.NoError(t, err)
	payload, carrier = s.Batches()[0], s.Batches()[1]
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	before := snapshotSpoolFiles(t, cfg.Directory)
	require.ErrorIs(t, s.MarkOffered("hunter", "session", 2), ErrDestinationBlocked, "a loss-only carrier cannot advance cumulative admission over blocked ordinary payload")
	offered, err := s.OfferedThrough("hunter", "session")
	require.NoError(t, err)
	require.Zero(t, offered)
	require.Error(t, s.AckOffered("hunter", "session", 2))
	require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
	retained, err := s.MarkLossOffered(carrier)
	require.NoError(t, err)
	require.True(t, retained)
	lossOffered, err := s.LossOfferedThrough("hunter", "session")
	require.NoError(t, err)
	require.EqualValues(t, 2, lossOffered)
	offered, err = s.OfferedThrough("hunter", "session")
	require.NoError(t, err)
	require.Zero(t, offered)
	require.Error(t, s.AckOffered("hunter", "session", 2), "independent loss admission does not authorize ordinary custody retirement")
	all := s.Batches()
	require.Len(t, all, 2)
	require.True(t, proto.Equal(payload, all[0]))
	require.True(t, proto.Equal(carrier, all[1]))
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
	require.NoError(t, s.MarkOffered("hunter", "session", 1))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonPermissionDenied))
	require.NoError(t, s.MarkOffered("hunter", "session", 2), "an already admitted prefix may be followed by a payload-free control")
	require.NoError(t, s.AckOffered("hunter", "session", 2))
	require.Empty(t, s.Batches())
	require.Equal(t, destinationaccess.Blocked, s.Status().DestinationAccess.Mode)
}

func TestEventDestinationAccessBlockedRetentionAndLossCarriers(t *testing.T) {
	for _, exhaustion := range []ExhaustionPolicy{DropOldest, DropNew} {
		t.Run(string(exhaustion), func(t *testing.T) {
			now := time.Unix(100, 0)
			cfg := boundConfig(t.TempDir())
			cfg.Clock, cfg.MaxAge, cfg.Policy = func() time.Time { return now }, time.Second, exhaustion
			s, err := Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			victim := s.records[0].path
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			blocked := s.Status().DestinationAccess
			now = now.Add(time.Second)
			require.NoError(t, s.MaintainRetention())
			require.FileExists(t, victim, "the exact deadline remains retained")
			now = now.Add(time.Nanosecond)
			before := snapshotSpoolFiles(t, cfg.Directory)
			_, err = s.Enqueue(batch("hunter", "session", 2, 3, 3))
			require.ErrorIs(t, err, ErrDestinationBlocked)
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory), "rejected production must not assign loss or expire old custody")
			require.NoError(t, s.MaintainRetention())
			require.NoFileExists(t, victim)
			require.Empty(t, s.Batches())
			require.Len(t, s.pendingLosses, 1)
			require.EqualValues(t, 2, s.pendingLosses[0].Count)
			require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 2}}, s.pendingLosses[0].EventSequenceRanges)
			result, err := s.FlushPendingLosses("hunter", "session", 2, 1)
			require.NoError(t, err)
			require.True(t, result.Stored)
			carrier := s.Batches()[0]
			require.Empty(t, carrier.Events)
			require.EqualValues(t, 2, carrier.Stats.Losses[0].Count)
			require.NoError(t, s.MarkOffered("hunter", "session", 2), "payload-free controls remain admissible")
			retained, err := s.MarkLossOffered(carrier)
			require.NoError(t, err)
			require.True(t, retained)
			require.NoError(t, s.AckOffered("hunter", "session", 2))
			require.Empty(t, s.Batches())
			require.False(t, s.HasPendingLosses())
			require.Equal(t, blocked, s.Status().DestinationAccess)
			direct := batch("hunter", "session", 3, 0, 0)
			direct.Stats = &eventsv1.EventBatchStats{Losses: ownRangeLoss(batch("hunter", "session", 3, 3, 3))}
			result, err = s.Enqueue(direct)
			require.NoError(t, err)
			require.True(t, result.Stored, "ordinary enqueue must still accept validated loss-only controls")
			require.NoError(t, s.MarkOffered("hunter", "session", 3))
			require.NoError(t, s.AckOffered("hunter", "session", 3))
		})
	}
}

func TestEventDestinationAccessUpgradePublicationOutcomes(t *testing.T) {
	for _, boundary := range []string{"manifest_rename", "journal_directory_sync", "manifest_directory_sync", "old_journal_cleanup"} {
		t.Run(boundary, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			retained := proto.Clone(s.Batches()[0]).(*eventsv1.ProtocolEventBatch)
			oldJournal := journalPath(cfg.Directory, s.generation)
			before := snapshotSpoolFiles(t, cfg.Directory)
			fs := defaultFS()
			switch boundary {
			case "manifest_rename":
				rename := fs.rename
				fs.rename = func(from, to string) error {
					if filepath.Base(to) == manifestFileName {
						return errors.New("injected access manifest rename")
					}
					return rename(from, to)
				}
			case "journal_directory_sync", "manifest_directory_sync":
				syncs := 0
				fs.syncDir = func(path string) error {
					syncs++
					if syncs == 1 && boundary == "journal_directory_sync" || syncs == 2 && boundary == "manifest_directory_sync" {
						return errors.New("injected access directory sync")
					}
					return syncDirectory(path)
				}
			case "old_journal_cleanup":
				fs.remove = func(path string) error {
					if path == oldJournal {
						return errors.New("injected access cleanup")
					}
					return os.Remove(path)
				}
			}
			s.fs = fs
			err = s.BlockDestination(destinationaccess.ReasonPermissionDenied)
			require.Error(t, err)
			uncertain := strings.HasSuffix(boundary, "directory_sync")
			require.Equal(t, uncertain, s.Status().DurabilityUncertain)
			if uncertain {
				require.ErrorIs(t, err, ErrDurabilityUncertain)
			}
			if boundary == "manifest_rename" {
				require.False(t, s.Status().DestinationAccessPresent)
				require.True(t, s.Status().DestinationAccessPending)
				require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
				_, err = s.Enqueue(batch("hunter", "session", 2, 3, 3))
				require.ErrorIs(t, err, ErrDestinationBlocked)
			}
			require.FileExists(t, s.records[0].path)
			require.NoError(t, s.Close())
			reopened, err := Open(cfg)
			require.NoError(t, err)
			defer reopened.Close()
			require.True(t, proto.Equal(retained, reopened.Batches()[0]))
			committed := boundary == "manifest_directory_sync" || boundary == "old_journal_cleanup"
			require.Equal(t, committed, reopened.Status().DestinationAccessPresent)
			if committed {
				require.Equal(t, destinationaccess.Blocked, reopened.Status().DestinationAccess.Mode)
			}
		})
	}
}

func TestEventDestinationAccessJournalPublicationOutcomes(t *testing.T) {
	for _, operation := range []string{"block", "enable"} {
		for _, boundary := range []string{"open", "partial_write", "sync", "committed_cleanup"} {
			t.Run(operation+"/"+boundary, func(t *testing.T) {
				cfg := boundConfig(t.TempDir())
				s, err := Open(cfg)
				require.NoError(t, err)
				policy := boundPolicy("session")
				require.NoError(t, s.BindSessionPolicy(policy))
				require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
				if operation == "block" {
					require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
				}
				prior := s.Status().DestinationAccess
				before := snapshotSpoolFiles(t, cfg.Directory)
				fs := defaultFS()
				if boundary == "committed_cleanup" {
					s.config.CheckpointEvery = 1
					oldJournal := journalPath(cfg.Directory, s.generation)
					fs.remove = func(path string) error {
						if path == oldJournal {
							return errors.New("injected committed access cleanup")
						}
						return os.Remove(path)
					}
				} else {
					open := fs.openFile
					fs.openFile = func(path string, flags int, mode os.FileMode) (spoolFile, error) {
						if boundary == "open" {
							return nil, errors.New("injected access journal open")
						}
						f, err := open(path, flags, mode)
						if err != nil {
							return nil, err
						}
						if boundary == "sync" {
							return &faultFile{spoolFile: f, sync: func() error { return errors.New("injected access journal sync") }}, nil
						}
						return &faultFile{spoolFile: f, write: func(payload []byte) (int, error) {
							n, err := f.Write(payload[:len(payload)/2])
							return n, errors.Join(io.ErrShortWrite, err)
						}}, nil
					}
				}
				s.fs = fs
				if operation == "block" {
					err = s.BlockDestination(destinationaccess.ReasonPermissionDenied)
				} else {
					err = s.EnableDestinationAfterAuthentication(policy, prior)
				}
				require.Error(t, err)
				uncertain := boundary == "partial_write" || boundary == "sync"
				require.Equal(t, uncertain, s.Status().DurabilityUncertain)
				if uncertain {
					require.ErrorIs(t, err, ErrDurabilityUncertain)
					require.ErrorIs(t, s.MaintainRetention(), ErrDurabilityUncertain)
				}
				if boundary == "open" {
					require.Equal(t, prior, s.Status().DestinationAccess)
					require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
					if operation == "block" {
						require.True(t, s.Status().DestinationAccessPending)
					}
				}
				require.NoError(t, s.Close())
				reopened, err := Open(cfg)
				require.NoError(t, err)
				defer reopened.Close()
				committed := boundary == "sync" || boundary == "committed_cleanup"
				if !committed {
					require.Equal(t, prior, reopened.Status().DestinationAccess)
				} else if operation == "block" {
					require.Equal(t, destinationaccess.Blocked, reopened.Status().DestinationAccess.Mode)
					require.NotEqual(t, prior.Generation, reopened.Status().DestinationAccess.Generation)
				} else {
					require.Equal(t, destinationaccess.Enabled, reopened.Status().DestinationAccess.Mode)
				}
				require.True(t, reopened.Status().DestinationAccessPresent)
			})
		}
	}
}

func TestEventDestinationAccessRetentionCommitsExactLossBeforeDeleting(t *testing.T) {
	for _, boundary := range []string{"open", "partial_write", "sync"} {
		t.Run(boundary, func(t *testing.T) {
			now := time.Unix(100, 0)
			cfg := boundConfig(t.TempDir())
			cfg.Clock, cfg.MaxAge = func() time.Time { return now }, time.Second
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 2))
			require.NoError(t, err)
			victim := s.records[0].path
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			blocked := s.Status().DestinationAccess
			fs := defaultFS()
			open := fs.openFile
			fs.openFile = func(path string, flags int, mode os.FileMode) (spoolFile, error) {
				if boundary == "open" {
					return nil, errors.New("injected retention open")
				}
				file, err := open(path, flags, mode)
				if err != nil {
					return nil, err
				}
				if boundary == "sync" {
					return &faultFile{spoolFile: file, sync: func() error { return errors.New("injected retention sync") }}, nil
				}
				return &faultFile{spoolFile: file, write: func(payload []byte) (int, error) {
					n, err := file.Write(payload[:len(payload)/2])
					return n, errors.Join(io.ErrShortWrite, err)
				}}, nil
			}
			s.fs = fs
			now = now.Add(2 * time.Second)
			require.Error(t, s.MaintainRetention())
			require.FileExists(t, victim, "a failed or uncertain loss commit must retain the old immutable payload")
			require.Equal(t, blocked, s.Status().DestinationAccess)
			require.NoError(t, s.Close())
			s, err = Open(cfg)
			require.NoError(t, err)
			defer s.Close()
			if boundary == "sync" {
				require.NoFileExists(t, victim)
				require.Empty(t, s.Batches())
			} else {
				require.FileExists(t, victim)
				require.Len(t, s.Batches(), 1)
				require.NoError(t, s.MaintainRetention())
				require.NoFileExists(t, victim)
			}
			require.Len(t, s.pendingLosses, 1)
			require.EqualValues(t, 2, s.pendingLosses[0].Count)
			require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 2}}, s.pendingLosses[0].EventSequenceRanges)
			require.Equal(t, blocked, s.Status().DestinationAccess)
		})
	}
}

func TestEventDestinationAccessInvalidReasonAndDetachedStatusAreObservational(t *testing.T) {
	cfg := boundConfig(t.TempDir())
	s, err := Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
	before, status := snapshotSpoolFiles(t, cfg.Directory), s.Status()
	for _, reason := range []destinationaccess.Reason{"", "arbitrary remote error"} {
		require.Error(t, s.BlockDestination(reason))
		require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		require.Equal(t, status, s.Status())
	}
	changed := s.DestinationAccessChanges()
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	select {
	case <-changed:
	default:
		t.Fatal("committed block must wake all access waiters")
	}
	blocked := s.Status()
	copyStatus := blocked
	copyStatus.DestinationAccess.Mode = destinationaccess.Enabled
	copyStatus.DestinationAccess.Generation = "changed"
	require.Equal(t, blocked, s.Status())
	changed = s.DestinationAccessChanges()
	require.NoError(t, s.EnableDestinationAfterAuthentication(boundPolicy("session"), blocked.DestinationAccess))
	select {
	case <-changed:
	default:
		t.Fatal("committed enable must wake all access waiters")
	}
}

func TestEventDestinationAccessMalformedRecoveryPreservesDisk(t *testing.T) {
	for _, malformed := range []string{"missing", "version", "mode", "reason", "generation", "hidden_in_legacy", "unknown_access_field", "unknown_manifest_field"} {
		t.Run(malformed, func(t *testing.T) {
			cfg := boundConfig(t.TempDir())
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(boundPolicy("session")))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 1))
			require.NoError(t, err)
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			require.NoError(t, s.Close())
			path := filepath.Join(cfg.Directory, manifestFileName)
			payload, err := os.ReadFile(path)
			require.NoError(t, err)
			var document map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(payload, &document))
			var accessKey string
			for key := range document {
				if strings.EqualFold(strings.ReplaceAll(key, "_", ""), "destinationaccess") {
					accessKey = key
				}
			}
			require.NotEmpty(t, accessKey)
			var access map[string]any
			require.NoError(t, json.Unmarshal(document[accessKey], &access))
			switch malformed {
			case "missing":
				delete(document, accessKey)
			case "version":
				access["version"] = 999
			case "mode":
				access["mode"] = "future_mode"
			case "reason":
				access["reason"] = "private remote error must not escape"
			case "generation":
				access["generation"] = "bad"
			case "hidden_in_legacy":
				document["version"] = json.RawMessage("2")
			case "unknown_access_field":
				access["future_field"] = true
			case "unknown_manifest_field":
				document["future_field"] = json.RawMessage("true")
			}
			if malformed != "missing" {
				document[accessKey], err = json.Marshal(access)
				require.NoError(t, err)
			}
			payload, err = json.Marshal(document)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, payload, 0600))
			require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, ".record-orphan"), []byte("preserve on refusal"), 0600))
			before := snapshotSpoolFiles(t, cfg.Directory)
			_, err = Open(cfg)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private remote error must not escape")
			require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
		})
	}
}

func TestEventDestinationAccessStorageDowngradeFenceAndLegacyBinding(t *testing.T) {
	for _, bound := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "bound"}[bound], func(t *testing.T) {
			cfg := Config{Directory: t.TempDir()}
			policy := sessionPolicy("session", "reliable", false)
			if bound {
				cfg = boundConfig(cfg.Directory)
				policy = boundPolicy("session")
			}
			s, err := Open(cfg)
			require.NoError(t, err)
			require.NoError(t, s.BindSessionPolicy(policy))
			_, err = s.Enqueue(batch("hunter", "session", 1, 1, 1))
			require.NoError(t, err)
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			if bound {
				require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
			} else {
				require.ErrorIs(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess), ErrDestinationBinding, "an unbound legacy policy has no authenticated destination authority")
			}
			require.NoError(t, s.Close())
			m, err := readManifest(filepath.Join(cfg.Directory, manifestFileName))
			require.NoError(t, err)
			require.EqualValues(t, 3, m.Version)
			journal, err := os.ReadFile(journalPath(cfg.Directory, m.Generation))
			require.NoError(t, err)
			// These are the pre-access readManifest and resolveJournal version
			// predicates. Their permissive JSON decoder cannot hide storage v3.
			oldManifestAccepts := (m.Version == uint32(1) || m.Version == uint32(2)) && m.Generation != 0
			require.False(t, oldManifestAccepts)
			oldJournalAccepts := string(journal[:8]) == string(journalMagic[:]) && binary.BigEndian.Uint32(journal[8:12]) == uint32(2) && binary.BigEndian.Uint64(journal[12:20]) == m.Generation
			require.False(t, oldJournalAccepts)
			if !bound {
				before := snapshotSpoolFiles(t, cfg.Directory)
				_, err = Open(boundConfig(cfg.Directory))
				require.ErrorIs(t, err, ErrLegacyDestinationUnbound)
				require.Equal(t, before, snapshotSpoolFiles(t, cfg.Directory))
			}
		})
	}
}
