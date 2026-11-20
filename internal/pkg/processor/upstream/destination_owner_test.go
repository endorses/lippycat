package upstream

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func ownerTestBinding() eventdest.Binding {
	return eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: strings.Repeat("ab", 32)}
}

func openDestinationOwnerTest(t *testing.T, path string, binding eventdest.Binding) *destinationOwner {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		require.NoError(t, os.Chmod(path, 0700))
	}
	owner, err := prepareDestinationOwner(path, binding)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, owner.Close()) })
	return owner
}

func destinationOwnerFiles(t *testing.T, path string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	require.NoError(t, filepath.WalkDir(path, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		payload, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(path, name)
		if err != nil {
			return err
		}
		files[relative] = string(payload)
		return nil
	}))
	return files
}

func TestDestinationOwnerRestartAndStaleAuthentication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root")
	binding := ownerTestBinding()
	owner := openDestinationOwnerTest(t, path, binding)
	require.False(t, owner.Initialized())
	require.True(t, owner.Status().DestinationAccessPending)
	require.ErrorIs(t, owner.WithPayloadAdmission(func() error { t.Fatal("uninitialized admission"); return nil }), eventspool.ErrDestinationBlocked)
	require.NoError(t, owner.Initialize(nil))
	require.NoError(t, owner.WithPayloadAdmission(func() error { return nil }))
	changes := owner.DestinationAccessChanges()
	require.NoError(t, owner.BlockDestination(destinationaccess.ReasonOperatorBlock))
	select {
	case <-changes:
	default:
		t.Fatal("block did not notify waiting producers")
	}
	first := owner.Status().DestinationAccess
	require.NoError(t, owner.Close())
	owner = openDestinationOwnerTest(t, path, binding)
	require.True(t, owner.Initialized())
	require.Equal(t, first, owner.Status().DestinationAccess)
	require.NoError(t, owner.BlockDestination(destinationaccess.ReasonPermissionDenied))
	second := owner.Status().DestinationAccess
	require.NotEqual(t, first.Generation, second.Generation)
	require.ErrorIs(t, owner.EnableDestinationAfterAuthentication(binding, first), destinationaccess.ErrStateChanged)
	wrong := binding
	wrong.AuthoritySPKIFingerprint = strings.Repeat("cd", 32)
	require.ErrorIs(t, owner.EnableDestinationAfterAuthentication(wrong, second), eventspool.ErrDestinationBinding)
	require.NoError(t, owner.EnableDestinationAfterAuthentication(binding, second))
	require.Equal(t, second.Generation, owner.Status().DestinationAccess.Generation)
	require.NoError(t, owner.Close())
	owner = openDestinationOwnerTest(t, path, binding)
	require.Equal(t, destinationaccess.Enabled, owner.Status().DestinationAccess.Mode)
	require.Equal(t, second.Generation, owner.Status().DestinationAccess.Generation)
}

func TestDestinationOwnerLegacyBindingCannotClearBlock(t *testing.T) {
	owner := openDestinationOwnerTest(t, t.TempDir(), eventdest.Binding{})
	reason := destinationaccess.ReasonOperatorBlock
	require.NoError(t, owner.Initialize(&reason))
	require.ErrorIs(t, owner.EnableDestinationAfterAuthentication(eventdest.Binding{}, owner.Status().DestinationAccess), eventspool.ErrDestinationBinding)
	require.ErrorIs(t, owner.WithPayloadAdmission(func() error { t.Fatal("blocked admission"); return nil }), eventspool.ErrDestinationBlocked)
}

func TestDestinationOwnerFailedReblockFencesEarlierAuthentication(t *testing.T) {
	owner := openDestinationOwnerTest(t, t.TempDir(), ownerTestBinding())
	require.NoError(t, owner.Initialize(nil))
	require.NoError(t, owner.BlockDestination(destinationaccess.ReasonOperatorBlock))
	first := owner.Status().DestinationAccess
	replace := owner.replace
	owner.replace = func(string, []byte) (securestore.Outcome, error) {
		return securestore.NotCommitted, errors.New("injected publication failure")
	}
	require.Equal(t, securestore.NotCommitted, securestore.OutcomeOf(owner.BlockDestination(destinationaccess.ReasonPermissionDenied)))
	require.True(t, owner.Status().DestinationAccessPending)
	require.Equal(t, first, owner.Status().DestinationAccess)
	require.ErrorIs(t, owner.EnableDestinationAfterAuthentication(owner.binding, first), destinationaccess.ErrStateChanged)
	require.ErrorIs(t, owner.WithPayloadAdmission(func() error { t.Fatal("pending block admission"); return nil }), eventspool.ErrDestinationBlocked)
	owner.replace = replace
	require.NoError(t, owner.BlockDestination(destinationaccess.ReasonAuthenticationRejected))
	require.False(t, owner.Status().DestinationAccessPending)
	require.ErrorIs(t, owner.EnableDestinationAfterAuthentication(owner.binding, first), destinationaccess.ErrStateChanged)
	require.NoError(t, owner.EnableDestinationAfterAuthentication(owner.binding, owner.Status().DestinationAccess))
}

func TestDestinationOwnerPublicationOutcomes(t *testing.T) {
	for _, operation := range []string{"block", "enable"} {
		for _, outcome := range []string{"not_committed", "uncertain_old", "uncertain_new", "committed_error"} {
			t.Run(operation+"/"+outcome, func(t *testing.T) {
				path := t.TempDir()
				owner := openDestinationOwnerTest(t, path, ownerTestBinding())
				require.NoError(t, owner.Initialize(nil))
				if operation == "enable" {
					require.NoError(t, owner.BlockDestination(destinationaccess.ReasonOperatorBlock))
				}
				before := owner.Status().DestinationAccess
				replace := owner.replace
				owner.replace = func(name string, payload []byte) (securestore.Outcome, error) {
					if outcome == "uncertain_new" || outcome == "committed_error" {
						_, err := replace(name, payload)
						require.NoError(t, err)
					}
					result := securestore.Uncertain
					if outcome == "not_committed" {
						result = securestore.NotCommitted
					}
					if outcome == "committed_error" {
						result = securestore.Committed
					}
					return result, errors.New("injected storage failure")
				}
				var err error
				if operation == "block" {
					err = owner.BlockDestination(destinationaccess.ReasonPermissionDenied)
				} else {
					err = owner.EnableDestinationAfterAuthentication(owner.binding, before)
				}
				require.Error(t, err)
				status := owner.Status()
				if outcome == "committed_error" {
					require.Equal(t, securestore.Committed, securestore.OutcomeOf(err))
					require.NotEqual(t, before, status.DestinationAccess)
				} else {
					require.Equal(t, before, status.DestinationAccess)
				}
				if strings.HasPrefix(outcome, "uncertain") {
					require.ErrorIs(t, err, eventspool.ErrDurabilityUncertain)
					require.True(t, status.DurabilityUncertain)
					require.ErrorIs(t, owner.BlockDestination(destinationaccess.ReasonOperatorBlock), eventspool.ErrDurabilityUncertain)
					require.ErrorIs(t, owner.WithPayloadAdmission(func() error { t.Fatal("uncertain admission"); return nil }), eventspool.ErrDurabilityUncertain)
				}
				require.NoError(t, owner.Close())
				owner = openDestinationOwnerTest(t, path, ownerTestBinding())
				if outcome == "uncertain_new" || outcome == "committed_error" {
					require.NotEqual(t, before, owner.Status().DestinationAccess)
				} else {
					require.Equal(t, before, owner.Status().DestinationAccess)
				}
			})
		}
	}
}

func TestDestinationOwnerRefusalPreservesExistingFiles(t *testing.T) {
	for _, mutation := range []string{"wrong_binding", "missing_guard", "missing_checkpoint", "malformed_guard", "unknown_entry", "duplicate_checkpoint", "unknown_checkpoint", "null_checkpoint", "wrong_case_checkpoint"} {
		t.Run(mutation, func(t *testing.T) {
			path := t.TempDir()
			owner := openDestinationOwnerTest(t, path, ownerTestBinding())
			require.NoError(t, owner.Initialize(nil))
			require.NoError(t, owner.BlockDestination(destinationaccess.ReasonOperatorBlock))
			require.NoError(t, owner.Close())
			require.NoError(t, os.Remove(filepath.Join(path, destinationLockName(destinationAccessCheckpointName))))
			binding := ownerTestBinding()
			checkpoint := filepath.Join(path, destinationAccessCheckpointName)
			switch mutation {
			case "wrong_binding":
				binding.DestinationID = "another-receiver"
			case "missing_guard":
				require.NoError(t, os.RemoveAll(filepath.Join(path, destinationAccessGuardDirectory)))
			case "missing_checkpoint":
				require.NoError(t, os.Remove(checkpoint))
			case "malformed_guard":
				require.NoError(t, os.WriteFile(filepath.Join(path, destinationAccessGuardDirectory, destinationAccessGuardOwner, "manifest.json"), []byte("{}"), 0600))
			case "unknown_entry":
				require.NoError(t, os.WriteFile(filepath.Join(path, "unknown"), []byte("unchanged"), 0600))
			case "duplicate_checkpoint", "unknown_checkpoint", "null_checkpoint", "wrong_case_checkpoint":
				payload, err := os.ReadFile(checkpoint)
				require.NoError(t, err)
				text := string(payload)
				if mutation == "duplicate_checkpoint" {
					text = strings.Replace(text, "{", "{\"version\":1,", 1)
				}
				if mutation == "unknown_checkpoint" {
					text = strings.Replace(text, "{", "{\"unexpected\":1,", 1)
				}
				if mutation == "null_checkpoint" {
					text = strings.Replace(text, "\"reason\":\"operator_block\"", "\"reason\":null", 1)
				}
				if mutation == "wrong_case_checkpoint" {
					text = strings.Replace(text, "\"mode\"", "\"Mode\"", 1)
				}
				require.NoError(t, os.WriteFile(checkpoint, []byte(text), 0600))
			}
			before := destinationOwnerFiles(t, path)
			_, err := prepareDestinationOwner(path, binding)
			require.Error(t, err)
			require.Equal(t, before, destinationOwnerFiles(t, path))
		})
	}
}

func TestDestinationOwnerInitializationCannotEraseFailedBlock(t *testing.T) {
	owner := openDestinationOwnerTest(t, t.TempDir(), ownerTestBinding())
	replace := owner.replace
	owner.replace = func(string, []byte) (securestore.Outcome, error) {
		return securestore.NotCommitted, errors.New("injected initialization failure")
	}
	reason := destinationaccess.ReasonOperatorBlock
	require.Error(t, owner.Initialize(&reason))
	require.False(t, owner.Initialized())
	require.True(t, owner.Status().DestinationAccessPending)
	owner.replace = replace
	require.ErrorIs(t, owner.Initialize(nil), destinationaccess.ErrStateChanged)
	require.NoError(t, owner.Initialize(&reason))
	require.Equal(t, destinationaccess.Blocked, owner.Status().DestinationAccess.Mode)
}

func TestDestinationOwnerGuardAndLifetimeLock(t *testing.T) {
	path := t.TempDir()
	owner := openDestinationOwnerTest(t, path, ownerTestBinding())
	require.NoError(t, owner.Initialize(nil))
	_, err := prepareDestinationOwner(path, ownerTestBinding())
	require.ErrorIs(t, err, securestore.ErrLocked)
	// The guard sorts before every SHA256 route directory. Older routers reach
	// an invalid event spool manifest before they can start a real child sender.
	require.True(t, destinationAccessGuardDirectory < strings.Repeat("0", 64))
	_, err = eventspool.Open(eventspool.Config{Directory: filepath.Join(path, destinationAccessGuardDirectory, destinationAccessGuardOwner), MaxBytes: 1 << 20, MaxRecordBytes: 1 << 16})
	require.Error(t, err)
	require.ErrorContains(t, err, "unsupported version or generation")
	require.NoError(t, owner.Close())
	owner = openDestinationOwnerTest(t, path, ownerTestBinding())
	require.True(t, owner.Initialized())
}

func TestDestinationOwnerAdmissionSerializesWithBlock(t *testing.T) {
	owner := openDestinationOwnerTest(t, t.TempDir(), ownerTestBinding())
	require.NoError(t, owner.Initialize(nil))
	entered, release := make(chan struct{}), make(chan struct{})
	admitted := make(chan error, 1)
	go func() { admitted <- owner.WithPayloadAdmission(func() error { close(entered); <-release; return nil }) }()
	<-entered
	blocked := make(chan error, 1)
	go func() { blocked <- owner.BlockDestination(destinationaccess.ReasonOperatorBlock) }()
	close(release)
	require.NoError(t, <-admitted)
	require.NoError(t, <-blocked)
	require.ErrorIs(t, owner.WithPayloadAdmission(func() error { t.Fatal("post-block payload admission"); return nil }), eventspool.ErrDestinationBlocked)
}
