//go:build hunter || all

package filtering

import (
	"errors"
	"os"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

var errApplicationPrepare = errors.New("detached application construction failed")
var errApplicationCleanup = errors.New("detached application cleanup failed")

type preparedTestUpdater struct {
	tokens                            []*preparedTestApplication
	prepareErr, closeErr, baselineErr error
	legacyCalls                       int
	installed                         []*management.Filter
}

func (u *preparedTestUpdater) UpdateFilters([]*management.Filter) { u.legacyCalls++ }
func (u *preparedTestUpdater) PrepareFiltersStateChecked(filters []*management.Filter, initialized bool) (sharedfilter.PreparedApplicationPolicy, error) {
	if u.prepareErr != nil {
		return nil, u.prepareErr
	}
	token := &preparedTestApplication{owner: u, filters: cloneFilters(filters), closeErr: u.closeErr}
	u.tokens = append(u.tokens, token)
	return token, nil
}

type preparedTestApplication struct {
	owner           *preparedTestUpdater
	filters         []*management.Filter
	commits, closes int
	closed          bool
	closeErr        error
}

func (p *preparedTestApplication) ValidateBaseline() error { return p.owner.baselineErr }
func (p *preparedTestApplication) Commit() error {
	if p.closed || p.commits > 0 {
		return errors.New("candidate reused")
	}
	p.commits++
	p.owner.installed = cloneFilters(p.filters)
	return nil
}
func (p *preparedTestApplication) Close() error {
	if !p.closed {
		p.closed = true
		p.closes++
	}
	return p.closeErr
}

func TestPreparedApplicationFailsBeforeOrdinaryBoundaryAndPendingPublication(t *testing.T) {
	u := &preparedTestUpdater{prepareErr: errApplicationPrepare}
	capture := &recordingRestarter{}
	boundary := &recordingPolicyCoordinator{}
	m := New("edge", capture, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(u)
	m.SetPolicyChangeCoordinator(boundary)
	first := []*management.Filter{applicationBPF("capture", "udp")}
	require.ErrorIs(t, m.SetInitialFilters(first), errApplicationPrepare)
	require.False(t, m.initialApplied)
	require.Empty(t, m.GetFilters())
	require.Zero(t, capture.calls)
	require.Zero(t, boundary.calls)
	require.Zero(t, u.legacyCalls)
	u.prepareErr = nil
	require.NoError(t, m.SetInitialFilters(first))
	require.Len(t, u.tokens, 1)
	require.Equal(t, 1, u.tokens[0].commits)
	require.Equal(t, 1, u.tokens[0].closes)
	u.prepareErr = errApplicationPrepare
	next := []*management.Filter{applicationBPF("capture", "tcp")}
	require.ErrorIs(t, m.SetInitialFilters(next), errApplicationPrepare)
	require.False(t, m.hasPendingInitial)
	require.Equal(t, first, m.GetFilters())
	require.Zero(t, boundary.calls)
	u.prepareErr = nil
	require.NoError(t, m.SetInitialFilters(next))
	require.True(t, m.hasPendingInitial)
	require.Len(t, u.tokens, 2)
	require.Zero(t, u.tokens[1].commits)
	require.Equal(t, 1, u.tokens[1].closes, "staging cannot retain accelerator resources")
	require.NoError(t, m.ApplyPendingInitialE())
	require.Len(t, u.tokens, 3, "actual apply constructs a fresh baseline")
	require.Equal(t, 1, u.tokens[2].commits)
	require.Equal(t, 1, u.tokens[2].closes)
	require.Equal(t, next, u.installed)
	require.Equal(t, 1, boundary.calls)
	require.Zero(t, u.legacyCalls)
}

func TestPreparedApplicationCleanupPrecedesPendingPublication(t *testing.T) {
	u := &preparedTestUpdater{}
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(u)
	m.SetPolicyChangeCoordinator(&recordingPolicyCoordinator{})
	require.NoError(t, m.SetInitialFilters(nil))
	u.closeErr = errApplicationCleanup
	require.ErrorIs(t, m.SetInitialFilters([]*management.Filter{applicationBPF("capture", "tcp")}), errApplicationCleanup)
	require.False(t, m.hasPendingInitial)
	require.Empty(t, m.GetFilters())
	require.Zero(t, u.tokens[1].commits)
	require.True(t, u.tokens[1].closed)
}

type rejectingPreparedBoundary struct{ calls int }

func (c *rejectingPreparedBoundary) ApplyPolicyChange(func() error) error {
	c.calls++
	return errors.New("boundary rejected")
}
func TestPreparedApplicationAbortsWithoutCommitWhenBoundaryRejects(t *testing.T) {
	u := &preparedTestUpdater{}
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(u)
	require.NoError(t, m.SetInitialFilters(nil))
	boundary := &rejectingPreparedBoundary{}
	m.SetPolicyChangeCoordinator(boundary)
	require.Error(t, m.replaceSnapshot([]*management.Filter{applicationBPF("capture", "tcp")}))
	require.Equal(t, 1, boundary.calls)
	require.Len(t, u.tokens, 2)
	require.Zero(t, u.tokens[1].commits)
	require.Equal(t, 1, u.tokens[1].closes)
	require.Empty(t, m.GetFilters())
}

func TestPreparedApplicationSharedFailurePrecedesDurableAcceptanceAndDuplicateCloses(t *testing.T) {
	cfg, key := policyfixture.Config(t)
	cfg.SigningKeyFile = ""
	u := &preparedTestUpdater{prepareErr: errApplicationPrepare}
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	require.NoError(t, m.InitializeSharedPolicy(cfg, []string{"bpf"}))
	t.Cleanup(func() { require.NoError(t, m.CloseSharedPolicy()) })
	m.SetApplicationFilterUpdater(u)
	signed, err := m.sharedPolicy.state.Verifier().Sign(key, 1, []*management.Filter{applicationBPF("shared/capture/bpf", "tcp")})
	require.NoError(t, err)
	require.ErrorIs(t, m.InitializePolicy(t.Context(), snapshotConnection{signed}), errApplicationPrepare)
	require.False(t, m.sharedPolicy.state.HasSnapshot())
	require.False(t, m.SharedStartupReady())
	require.Nil(t, m.sharedPolicy.pending)
	require.False(t, m.sharedPolicy.lease.fault)
	u.prepareErr = nil
	require.NoError(t, m.InitializePolicy(t.Context(), snapshotConnection{signed}))
	require.Len(t, u.tokens, 1)
	require.Equal(t, 1, u.tokens[0].commits)
	require.Equal(t, 1, u.tokens[0].closes)
	baseline, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	require.NoError(t, m.installSharedPolicy(signed, false))
	require.Len(t, u.tokens, 2)
	require.Zero(t, u.tokens[1].commits, "already-ready duplicate State.Accept skips callback")
	require.Equal(t, 1, u.tokens[1].closes)
	after, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	require.Equal(t, baseline, after)
	require.True(t, proto.Equal(signed, m.sharedPolicy.state.Latest()))
	m.SetPolicyChangeCoordinator(&recordingPolicyCoordinator{})
	next, err := m.sharedPolicy.state.Verifier().Sign(key, 2, []*management.Filter{applicationBPF("shared/capture/bpf", "udp")})
	require.NoError(t, err)
	require.NoError(t, m.InitializePolicy(t.Context(), snapshotConnection{next}))
	require.NotNil(t, m.sharedPolicy.pending)
	require.Len(t, u.tokens, 3)
	require.Zero(t, u.tokens[2].commits)
	require.Equal(t, 1, u.tokens[2].closes)
	require.True(t, proto.Equal(signed, m.sharedPolicy.state.Latest()))
	require.NoError(t, m.ApplyPendingInitialE())
	require.Len(t, u.tokens, 4)
	require.Equal(t, 1, u.tokens[3].commits)
	require.Equal(t, 1, u.tokens[3].closes)
	require.True(t, proto.Equal(next, m.sharedPolicy.state.Latest()))
	require.Zero(t, u.legacyCalls)
}

func TestPreparedApplicationFailureCannotBlockVerifiedLIWithdrawal(t *testing.T) {
	fixture := newCaptureLeaseFixture(t)
	signed := fixture.sign(t, 1, true)
	fixture.install(t, signed)
	u := &preparedTestUpdater{prepareErr: errApplicationPrepare}
	fixture.manager.SetApplicationFilterUpdater(u)
	candidate := proto.Clone(signed.Snapshot).(*management.PolicySnapshot)
	candidate.Revision = 2
	candidate.SourceIds = []string{"different-edge"}
	withdrawn, err := fixture.manager.sharedPolicy.state.Verifier().SignSnapshot(fixture.signer, candidate)
	require.NoError(t, err)
	require.ErrorContains(t, fixture.manager.InitializePolicy(t.Context(), snapshotConnection{withdrawn}), "excludes this source")
	require.True(t, fixture.manager.sharedPolicy.lease.fault)
	require.True(t, proto.Equal(withdrawn, fixture.manager.sharedPolicy.state.Latest()))
	require.Empty(t, u.tokens)
}

func TestPreparedApplicationBaselineFailureClosesBeforeBoundary(t *testing.T) {
	u := &preparedTestUpdater{baselineErr: errApplicationPrepare, closeErr: errApplicationCleanup}
	boundary := &recordingPolicyCoordinator{}
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(u)
	m.SetPolicyChangeCoordinator(boundary)
	err := m.SetInitialFilters(nil)
	require.ErrorIs(t, err, errApplicationPrepare)
	require.ErrorIs(t, err, errApplicationCleanup)
	require.Zero(t, boundary.calls)
	require.False(t, m.initialApplied)
	require.Equal(t, 1, u.tokens[0].closes)
	require.Zero(t, u.tokens[0].commits)
}

func TestPreparedApplicationSignedCaptureUsesSameCandidateBeforeDurableAcceptance(t *testing.T) {
	for _, owner := range []string{"shared_grant", "li"} {
		t.Run(owner, func(t *testing.T) {
			boundary := &captureGrantBoundary{}
			var m *Manager
			var signed *management.SignedPolicySnapshot
			if owner == "li" {
				fixture := newCaptureLeaseFixture(t)
				m, signed = fixture.manager, fixture.sign(t, 1, true)
				m.SetPolicyChangeCoordinator(boundary)
			} else {
				fixture := newSharedGrantFixture(t, true, boundary)
				m, signed = fixture.manager, fixture.snapshot
			}
			u := &preparedTestUpdater{prepareErr: errApplicationPrepare}
			m.SetApplicationFilterUpdater(u)
			require.ErrorIs(t, m.InitializePolicy(t.Context(), snapshotConnection{signed}), errApplicationPrepare)
			require.False(t, m.sharedPolicy.state.HasSnapshot())
			require.Nil(t, m.sharedPolicy.lease.snapshot)
			require.Empty(t, boundary.snapshots)
			u.prepareErr = nil
			require.NoError(t, m.InitializePolicy(t.Context(), snapshotConnection{signed}))
			require.Len(t, u.tokens, 1)
			require.Equal(t, 1, u.tokens[0].commits)
			require.Equal(t, 1, u.tokens[0].closes)
			require.Len(t, boundary.snapshots, 1)
			require.Zero(t, u.legacyCalls)
		})
	}
}

func TestPreparedApplicationCommittedCleanupErrorPreservesPublishedPolicy(t *testing.T) {
	u := &preparedTestUpdater{closeErr: errApplicationCleanup}
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(u)
	filters := []*management.Filter{applicationBPF("capture", "udp")}
	require.ErrorIs(t, m.SetInitialFilters(filters), errApplicationCleanup)
	require.True(t, m.initialApplied)
	require.Equal(t, filters, m.GetFilters())
	require.Equal(t, filters, u.installed)
	require.Equal(t, 1, u.tokens[0].commits)
	require.Equal(t, 1, u.tokens[0].closes)
}
