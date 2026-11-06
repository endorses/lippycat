//go:build hunter || all

package filtering

import (
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
)

type ordinaryPublicationCoordinator struct {
	before, after        error
	inside               func()
	skip, restart, twice bool
}

func (c *ordinaryPublicationCoordinator) install(apply func() error) error {
	if c.before != nil {
		return c.before
	}
	if c.skip {
		return nil
	}
	if err := apply(); err != nil {
		return err
	}
	if c.inside != nil {
		c.inside()
	}
	if c.twice {
		if err := apply(); err != nil {
			return err
		}
	}
	return c.after
}
func (c *ordinaryPublicationCoordinator) ApplyPolicyChange(apply func() error) error {
	return c.install(apply)
}
func (c *ordinaryPublicationCoordinator) ApplyApplicationPolicyChange(hot, restart, _ func() error) error {
	if c.restart {
		return c.install(restart)
	}
	return c.install(hot)
}

type ordinaryPublicationRestarter struct {
	recordingRestarter
	failure error
}

func (r *ordinaryPublicationRestarter) Restart(filters []*management.Filter) error {
	if r.failure != nil {
		return r.failure
	}
	return r.recordingRestarter.Restart(filters)
}

type ordinaryPublicationState struct {
	effective, desired, pending []*management.Filter
	hasPending, initialApplied  bool
}

func ordinaryState(m *Manager) ordinaryPublicationState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return ordinaryPublicationState{cloneFilters(m.filters), cloneFilters(m.desiredFilters), cloneFilters(m.pendingInitial), m.hasPendingInitial, m.initialApplied}
}

func TestOrdinaryManagerStatePublishedBeforeCoordinatorReturns(t *testing.T) {
	for _, path := range []string{"hot reload", "restart callback", "strict capture"} {
		t.Run(path, func(t *testing.T) {
			r := &ordinaryPublicationRestarter{}
			u := &recordingApplicationUpdater{}
			m := New("edge", r, noopDisconnectMarker{})
			if path != "strict capture" {
				m.SetApplicationFilterUpdater(u)
			}
			old := []*management.Filter{applicationRule("mail", "old")}
			next := []*management.Filter{applicationRule("mail", "next")}
			require.NoError(t, m.SetInitialFilters(old))
			coordinator := &ordinaryPublicationCoordinator{restart: path == "restart callback", twice: true}
			m.SetPolicyChangeCoordinator(coordinator)
			require.NoError(t, m.SetInitialFilters(next))
			priorUpdater, priorRestarts := u.calls, r.calls
			coordinator.inside = func() {
				require.Equal(t, next, m.GetFilters(), "activation reads GetFilters while the coordinator boundary is still held")
				state := ordinaryState(m)
				require.Equal(t, next, state.desired)
				require.Empty(t, state.pending)
				require.False(t, state.hasPending)
				require.True(t, state.initialApplied)
			}
			require.NoError(t, m.ApplyPendingInitialE())
			if path == "hot reload" {
				require.Equal(t, priorUpdater+1, u.calls, "repeated coordinator invocation installs only once")
				require.Equal(t, priorRestarts, r.calls)
			} else {
				require.Equal(t, priorRestarts+1, r.calls)
			}
			require.Equal(t, next, m.GetFilters())
		})
	}
}

func TestOrdinaryInstallationFailureDistinguishesPublishedPolicy(t *testing.T) {
	for _, failure := range []string{"before callback", "capture install", "after hot callback", "after restart callback", "missing callback"} {
		t.Run(failure, func(t *testing.T) {
			r := &ordinaryPublicationRestarter{}
			u := &recordingApplicationUpdater{}
			m := New("edge", r, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(u)
			old := []*management.Filter{applicationRule("mail", "old")}
			next := []*management.Filter{applicationRule("mail", "next")}
			require.NoError(t, m.SetInitialFilters(old))
			c := &ordinaryPublicationCoordinator{}
			m.SetPolicyChangeCoordinator(c)
			require.NoError(t, m.SetInitialFilters(next))
			before := ordinaryState(m)
			cause := errors.New("installation refused")
			switch failure {
			case "before callback":
				c.before = cause
			case "capture install":
				c.restart = true
				r.failure = cause
			case "after hot callback":
				c.after = cause
			case "after restart callback":
				c.restart = true
				c.after = cause
			case "missing callback":
				c.skip = true
			}
			err := m.ApplyPendingInitialE()
			if failure == "missing callback" {
				require.ErrorContains(t, err, "did not install candidate")
			} else {
				require.ErrorIs(t, err, cause)
			}
			published := failure == "capture install" || failure == "after hot callback" || failure == "after restart callback"
			require.Equal(t, published, sharedfilter.IsPolicyPublished(err))
			if published {
				require.Equal(t, next, m.GetFilters(), "published authority cannot be rolled back by recreating old definitions")
				require.Equal(t, next, ordinaryState(m).desired)
				require.False(t, ordinaryState(m).hasPending)
				require.False(t, m.CaptureAllowed(time.Now()), "published but incomplete installation must fence admission")
				require.Equal(t, "policy_installation_pending", m.CaptureAuthorityStatus(time.Now()).Reason)
				require.Equal(t, next, u.filters[len(u.filters)-1])
				// Reconnection must stage recovery even when the same definitions
				// are already published. Recovery must not recompile/recommit them.
				require.NoError(t, m.SetInitialFilters(next))
				require.True(t, ordinaryState(m).hasPending)
			} else {
				require.Equal(t, before, ordinaryState(m))
				require.Equal(t, old, m.GetFilters())
				require.Equal(t, old, u.filters[len(u.filters)-1])
			}
			updaterCalls := u.calls
			c.before, c.after, c.skip, r.failure = nil, nil, false, nil
			require.NoError(t, m.ApplyPendingInitialE(), "the retained candidate can be retried after failure")
			require.Equal(t, next, m.GetFilters())
			require.True(t, m.CaptureAllowed(time.Now()))
			if published {
				require.Equal(t, updaterCalls, u.calls, "recovering capture does not republish matcher lifetimes")
			}
		})
	}
}

type initialPublicationRestarter struct {
	recordingRestarter
	observe func() error
}

func (r *initialPublicationRestarter) ApplyInitialFilters(filters []*management.Filter) error {
	if err := r.observe(); err != nil {
		return err
	}
	return r.recordingRestarter.ApplyInitialFilters(filters)
}

func TestOrdinaryInitialReadinessPublishesAfterSuccessfulInstall(t *testing.T) {
	r := &initialPublicationRestarter{}
	m := New("edge", r, noopDisconnectMarker{})
	u := &recordingApplicationUpdater{}
	m.SetApplicationFilterUpdater(u)
	candidate := []*management.Filter{applicationBPF("bpf", "udp")}
	cause := errors.New("initial capture installation failed")
	r.observe = func() error {
		require.False(t, ordinaryState(m).initialApplied)
		require.Empty(t, m.GetFilters(), "initial policy is not visible before capture installation succeeds")
		return cause
	}
	before := ordinaryState(m)
	require.ErrorIs(t, m.SetInitialFilters(candidate), cause)
	require.Equal(t, before, ordinaryState(m))
	r.observe = func() error {
		require.False(t, ordinaryState(m).initialApplied)
		return nil
	}
	require.NoError(t, m.SetInitialFilters(candidate))
	require.True(t, ordinaryState(m).initialApplied)
	require.Equal(t, candidate, m.GetFilters())
}
