package eventspool

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/stretchr/testify/require"
)

func TestProductionAdmissionSerializesBlockAndChecksFullPolicy(t *testing.T) {
	s, err := Open(boundConfig(t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	policy := boundPolicy("session")
	require.NoError(t, s.BindSessionPolicy(policy))
	entered, release := make(chan struct{}), make(chan struct{})
	admitted := make(chan error, 1)
	go func() {
		admitted <- s.WithProductionAdmission(policy, func() { close(entered); <-release })
	}()
	<-entered
	blocked := make(chan error, 1)
	go func() { blocked <- s.BlockDestinationForPolicy(policy, destinationaccess.ReasonOperatorBlock) }()
	close(release)
	require.NoError(t, <-admitted)
	require.NoError(t, <-blocked)
	called := false
	require.ErrorIs(t, s.WithProductionAdmission(policy, func() { called = true }), ErrDestinationBlocked)
	require.False(t, called)
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
	for _, alter := range []func(*SessionPolicy){
		func(p *SessionPolicy) { p.ProducerSessionID = "retired" },
		func(p *SessionPolicy) { p.AnalysisFingerprint = "different" },
		func(p *SessionPolicy) { p.IncludeHTTPHeaders = true },
		func(p *SessionPolicy) { p.AuthoritySPKIFingerprint = "different" },
	} {
		stale := policy
		alter(&stale)
		before := snapshotSpoolFiles(t, s.config.Directory)
		state := s.Status()
		require.ErrorIs(t, s.WithProductionAdmission(stale, func() { called = true }), destinationaccess.ErrStateChanged)
		require.ErrorIs(t, s.BlockDestinationForPolicy(stale, destinationaccess.ReasonPermissionDenied), destinationaccess.ErrStateChanged)
		require.ErrorIs(t, s.CheckSessionPolicy(stale), destinationaccess.ErrStateChanged)
		require.False(t, called)
		require.Equal(t, state, s.Status())
		require.Equal(t, before, snapshotSpoolFiles(t, s.config.Directory))
	}
}

func TestProductionAdmissionHonorsFailedBlockLatchAndStorageFault(t *testing.T) {
	s, err := Open(boundConfig(t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	policy := boundPolicy("session")
	require.NoError(t, s.BindSessionPolicy(policy))
	fs := defaultFS()
	fs.createTemp = func(string, string) (spoolFile, error) { return nil, errors.New("failed block publication") }
	s.fs = fs
	require.ErrorContains(t, s.BlockDestinationForPolicy(policy, destinationaccess.ReasonOperatorBlock), "failed block publication")
	called := false
	require.ErrorIs(t, s.WithProductionAdmission(policy, func() { called = true }), ErrDestinationBlocked)
	require.False(t, called)
	s.fs = defaultFS()
	require.NoError(t, s.BlockDestinationForPolicy(policy, destinationaccess.ReasonOperatorBlock))
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
	s.uncertain = true
	require.ErrorIs(t, s.WithProductionAdmission(policy, func() { called = true }), ErrDurabilityUncertain)
	require.False(t, called)
	s.uncertain = false
	require.NoError(t, s.Close())
	require.ErrorIs(t, s.WithProductionAdmission(policy, func() { called = true }), ErrClosed)
	stale := policy
	stale.ProducerSessionID = "retired"
	require.ErrorIs(t, s.WithProductionAdmission(stale, func() { called = true }), destinationaccess.ErrStateChanged)
	require.False(t, called)
}

func TestRetiredAccessCallbacksDoNotReportReplacementStorageFault(t *testing.T) {
	s, err := Open(boundConfig(t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() {
		s.uncertain, s.checkpointRequired, s.closed = false, false, false
		require.NoError(t, s.Close())
	})
	old := boundPolicy("old")
	require.NoError(t, s.BindSessionPolicy(old))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := s.Status().DestinationAccess
	require.NoError(t, s.CheckSessionPolicy(old), "healthy blocks still permit authentication")
	current := boundPolicy("replacement")
	require.NoError(t, s.ResetSession(current))
	for fault, cause := range map[string]error{"uncertain": ErrDurabilityUncertain, "checkpoint": ErrCheckpointRequired, "closed": ErrClosed} {
		t.Run(fault, func(t *testing.T) {
			s.uncertain, s.checkpointRequired, s.closed = fault == "uncertain", fault == "checkpoint", fault == "closed"
			require.ErrorIs(t, s.CheckSessionPolicy(old), destinationaccess.ErrStateChanged)
			require.ErrorIs(t, s.CheckSessionPolicy(current), cause, "current ownership must still report storage faults")
			require.ErrorIs(t, s.EnableDestinationAfterAuthentication(old, blocked), destinationaccess.ErrStateChanged)
			require.ErrorIs(t, s.BlockDestinationForPolicy(old, destinationaccess.ReasonPermissionDenied), destinationaccess.ErrStateChanged)
			require.ErrorIs(t, s.WithProductionAdmission(old, func() { t.Error("retired identity assigned") }), destinationaccess.ErrStateChanged)
			require.Equal(t, blocked, s.Status().DestinationAccess)
		})
	}
}
