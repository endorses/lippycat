//go:build hunter || all

package filtering

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

var errComposedCapture = errors.New("capture expression incompatible with confirmed link type")

type preflightRestarter struct {
	recordingRestarter
	failure               error
	validations, quiesces int
}

func (r *preflightRestarter) ValidateCaptureFilters([]*management.Filter) error {
	r.validations++
	return r.failure
}
func (r *preflightRestarter) Quiesce(context.Context) error { r.quiesces++; return nil }

type preflightManagerState struct {
	filters, desired, pending                                    []*management.Filter
	initialized, hasPending                                      bool
	application, restarts, ordinaryBoundaries, captureBoundaries int
}

func preflightState(m *Manager, r *preflightRestarter, u *recordingApplicationUpdater, c *captureGrantBoundary) preflightManagerState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return preflightManagerState{cloneFilters(m.filters), cloneFilters(m.desiredFilters), cloneFilters(m.pendingInitial), m.initialApplied, m.hasPendingInitial, u.calls, r.calls, c.ordinaryCalls, len(c.snapshots)}
}

func TestCapturePreflightRejectsOrdinaryPolicyBeforeAnyPublication(t *testing.T) {
	for _, path := range []string{"initial", "initial_empty", "registration_pending", "full_snapshot", "incremental_modify", "incremental_delete"} {
		t.Run(path, func(t *testing.T) {
			capture := &preflightRestarter{}
			updater := &recordingApplicationUpdater{}
			boundary := &captureGrantBoundary{}
			manager := New("edge", capture, noopDisconnectMarker{})
			manager.SetApplicationFilterUpdater(updater)
			manager.SetPolicyChangeCoordinator(boundary)
			if path != "initial" && path != "initial_empty" {
				require.NoError(t, manager.SetInitialFilters([]*management.Filter{applicationBPF("bpf", "udp")}))
			}
			before := preflightState(manager, capture, updater, boundary)
			capture.failure = errComposedCapture
			invalid := []*management.Filter{applicationBPF("bpf", "tcp")}
			switch path {
			case "initial", "registration_pending":
				require.ErrorIs(t, manager.SetInitialFilters(invalid), errComposedCapture)
			case "initial_empty":
				require.ErrorIs(t, manager.SetInitialFilters(nil), errComposedCapture)
			case "full_snapshot":
				manager.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: invalid})
			case "incremental_modify":
				manager.handleUpdate(&management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_MODIFY, Filter: invalid[0]})
			case "incremental_delete":
				manager.handleUpdate(&management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_DELETE, Filter: invalid[0]})
			}
			require.Positive(t, capture.validations)
			require.Equal(t, before, preflightState(manager, capture, updater, boundary))
			capture.failure = nil
			accepted := []*management.Filter{applicationBPF("bpf", "udp and port 53")}
			require.NoError(t, manager.SetInitialFilters(accepted))
			require.NoError(t, manager.ApplyPendingInitialE())
			require.True(t, manager.initialApplied)
			require.False(t, manager.hasPendingInitial)
			require.Equal(t, accepted, manager.GetFilters())
		})
	}
}

func TestSharedCapturePreflightPrecedesDurableAcceptanceAndPendingState(t *testing.T) {
	cfg, key := policyfixture.Config(t)
	cfg.SigningKeyFile = ""
	capture := &preflightRestarter{failure: errComposedCapture}
	updater := &recordingApplicationUpdater{}
	boundary := &captureGrantBoundary{}
	manager := New("edge", capture, noopDisconnectMarker{})
	require.NoError(t, manager.InitializeSharedPolicy(cfg, []string{"bpf"}))
	t.Cleanup(func() { require.NoError(t, manager.CloseSharedPolicy()) })
	manager.SetApplicationFilterUpdater(updater)
	manager.SetPolicyChangeCoordinator(boundary)
	signed, err := manager.sharedPolicy.state.Verifier().Sign(key, 1, []*management.Filter{applicationBPF("shared/capture/bpf", "tcp")})
	require.NoError(t, err)
	before := preflightState(manager, capture, updater, boundary)
	require.ErrorIs(t, manager.InitializePolicy(t.Context(), snapshotConnection{signed}), errComposedCapture)
	require.False(t, manager.sharedPolicy.state.HasSnapshot())
	require.False(t, manager.SharedStartupReady())
	require.False(t, manager.sharedPolicy.lease.fault)
	require.Nil(t, manager.sharedPolicy.pending)
	require.Equal(t, before, preflightState(manager, capture, updater, boundary))
	capture.failure = nil
	require.NoError(t, manager.InitializePolicy(t.Context(), snapshotConnection{signed}))
	require.True(t, manager.sharedPolicy.state.Ready())
	baseline, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	prior := manager.sharedPolicy.state.Latest()
	before = preflightState(manager, capture, updater, boundary)
	next, err := manager.sharedPolicy.state.Verifier().Sign(key, 2, []*management.Filter{applicationBPF("shared/capture/bpf", "udp")})
	require.NoError(t, err)
	capture.failure = errComposedCapture
	require.ErrorIs(t, manager.InitializePolicy(t.Context(), snapshotConnection{next}), errComposedCapture)
	require.True(t, proto.Equal(prior, manager.sharedPolicy.state.Latest()))
	require.True(t, manager.sharedPolicy.state.Ready())
	require.Nil(t, manager.sharedPolicy.pending)
	require.Equal(t, before, preflightState(manager, capture, updater, boundary))
	after, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	require.Equal(t, baseline, after)
	capture.failure = nil
	require.NoError(t, manager.InitializePolicy(t.Context(), snapshotConnection{next}))
	require.NotNil(t, manager.sharedPolicy.pending)
	require.NoError(t, manager.ApplyPendingInitialE())
	require.True(t, proto.Equal(next, manager.sharedPolicy.state.Latest()))
}

func TestCachedCapturePreflightCannotInitializeFromUninstallablePolicy(t *testing.T) {
	cfg, key := policyfixture.Config(t)
	cfg.SigningKeyFile = ""
	original := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	require.NoError(t, original.InitializeSharedPolicy(cfg, []string{"bpf"}))
	signed, err := original.sharedPolicy.state.Verifier().Sign(key, 1, []*management.Filter{applicationBPF("shared/capture/bpf", "tcp")})
	require.NoError(t, err)
	require.NoError(t, original.InitializePolicy(t.Context(), snapshotConnection{signed}))
	require.NoError(t, original.CloseSharedPolicy())
	baseline, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	cfg.Startup = "cached"
	capture := &preflightRestarter{failure: errComposedCapture}
	updater := &recordingApplicationUpdater{}
	boundary := &captureGrantBoundary{}
	manager := New("edge", capture, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	manager.SetPolicyChangeCoordinator(boundary)
	before := preflightState(manager, capture, updater, boundary)
	require.ErrorIs(t, manager.InitializeSharedPolicy(cfg, []string{"bpf"}), errComposedCapture)
	require.Equal(t, before, preflightState(manager, capture, updater, boundary))
	after, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	require.Equal(t, baseline, after)
	capture.failure = nil
	require.NoError(t, manager.InitializeSharedPolicy(cfg, []string{"bpf"}))
	t.Cleanup(func() { require.NoError(t, manager.CloseSharedPolicy()) })
	require.True(t, manager.initialApplied)
	require.True(t, manager.SharedStartupReady())
}

func TestSignedGrantCapturePreflightPrecedesDurableAndProducerBoundary(t *testing.T) {
	boundary := &captureGrantBoundary{}
	fixture := newSharedGrantFixture(t, true, boundary)
	manager := fixture.manager
	capture := &preflightRestarter{failure: errComposedCapture}
	updater := &recordingApplicationUpdater{}
	manager.captureRestarter = capture
	manager.SetApplicationFilterUpdater(updater)
	candidate := proto.Clone(fixture.snapshot.Snapshot).(*management.PolicySnapshot)
	candidate.Filters = []*management.Filter{applicationBPF("shared/capture/bpf", "tcp")}
	signed, err := fixture.verifier.SignSnapshot(fixture.signer, candidate)
	require.NoError(t, err)
	before := preflightState(manager, capture, updater, boundary)
	require.ErrorIs(t, manager.InitializePolicy(t.Context(), snapshotConnection{signed}), errComposedCapture)
	require.False(t, manager.sharedPolicy.state.HasSnapshot())
	require.Nil(t, manager.sharedPolicy.lease.snapshot)
	require.Empty(t, manager.sharedPolicy.lease.encoded)
	require.False(t, manager.sharedPolicy.lease.fault)
	require.Equal(t, before, preflightState(manager, capture, updater, boundary))
	capture.failure = nil
	require.NoError(t, manager.InitializePolicy(t.Context(), snapshotConnection{signed}))
	require.Len(t, boundary.snapshots, 1)
	require.True(t, proto.Equal(signed, manager.sharedPolicy.state.Latest()))
}

func TestLICapturePreflightPreservesReplacementStateAndAllowsRevocation(t *testing.T) {
	for _, revocation := range []bool{false, true} {
		t.Run(map[bool]string{false: "replacement", true: "source_revocation"}[revocation], func(t *testing.T) {
			fixture := newCaptureLeaseFixture(t)
			manager := fixture.manager
			capture := &preflightRestarter{}
			updater := &recordingApplicationUpdater{}
			boundary := &captureGrantBoundary{}
			manager.captureRestarter = capture
			manager.SetApplicationFilterUpdater(updater)
			manager.SetPolicyChangeCoordinator(boundary)
			first := fixture.sign(t, 1, true)
			fixture.install(t, first)
			before := preflightState(manager, capture, updater, boundary)
			lease := &manager.sharedPolicy.lease
			encoded := append([]byte(nil), lease.encoded...)
			lastWall, deadline, connected := lease.lastWall, lease.deadline, lease.connected
			baseline, err := os.ReadFile(fixture.config.StateFile)
			require.NoError(t, err)
			candidate := proto.Clone(first.Snapshot).(*management.PolicySnapshot)
			candidate.Revision = 2
			candidate.Filters[0].Pattern = "tcp"
			if revocation {
				candidate.SourceIds = []string{"different-edge"}
			}
			next, err := manager.sharedPolicy.state.Verifier().SignSnapshot(fixture.signer, candidate)
			require.NoError(t, err)
			capture.failure = errComposedCapture
			if revocation {
				// Withdrawing authority cannot depend on compiling a replacement
				// capture expression, including after the source has disappeared.
				validations := capture.validations
				require.ErrorContains(t, manager.InitializePolicy(t.Context(), snapshotConnection{next}), "excludes this source")
				require.Equal(t, validations, capture.validations)
				require.True(t, lease.fault)
				require.Empty(t, lease.encoded)
				require.Equal(t, 1, capture.quiesces)
				require.True(t, proto.Equal(next, manager.sharedPolicy.state.Latest()))
				return
			}
			require.ErrorIs(t, manager.InitializePolicy(t.Context(), snapshotConnection{next}), errComposedCapture)
			require.True(t, proto.Equal(first, manager.sharedPolicy.state.Latest()))
			require.True(t, manager.sharedPolicy.state.Ready())
			require.Equal(t, before, preflightState(manager, capture, updater, boundary))
			require.True(t, proto.Equal(first.Snapshot, lease.snapshot))
			require.Equal(t, encoded, lease.encoded)
			require.Equal(t, lastWall, lease.lastWall)
			require.Equal(t, deadline, lease.deadline)
			require.Equal(t, connected, lease.connected)
			require.False(t, lease.fault)
			require.Zero(t, capture.quiesces)
			after, err := os.ReadFile(fixture.config.StateFile)
			require.NoError(t, err)
			require.Equal(t, baseline, after)
			capture.failure = nil
			// The same signed revision remains eligible: rejection did not consume
			// its durable watermark.
			require.NoError(t, manager.InitializePolicy(t.Context(), snapshotConnection{next}))
			require.NoError(t, manager.ApplyPendingInitialE())
			require.True(t, proto.Equal(next, manager.sharedPolicy.state.Latest()))
		})
	}
}
