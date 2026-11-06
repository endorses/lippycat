//go:build hunter || all

package filtering

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

type initializedApplicationUpdater struct {
	initialized  bool
	publications []bool
}

func (u *initializedApplicationUpdater) UpdateFilters(filters []*management.Filter) {
	_ = u.UpdateFiltersStateChecked(filters, true)
}
func (u *initializedApplicationUpdater) UpdateFiltersChecked(filters []*management.Filter) error {
	return u.UpdateFiltersStateChecked(filters, true)
}
func (u *initializedApplicationUpdater) UpdateFiltersStateChecked(_ []*management.Filter, initialized bool) error {
	u.initialized = initialized
	u.publications = append(u.publications, initialized)
	return nil
}

type failingInitialRestarter struct{ observe func() }

func (r *failingInitialRestarter) Restart([]*management.Filter) error {
	return errors.New("capture failed")
}
func (r *failingInitialRestarter) ApplyInitialFilters([]*management.Filter) error {
	if r.observe != nil {
		r.observe()
	}
	return errors.New("capture failed")
}
func TestFirstEmptySnapshotPublishesAndLateUpdaterReplaysOnlyConfirmedPolicy(t *testing.T) {
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	first := &initializedApplicationUpdater{}
	m.SetApplicationFilterUpdater(first)
	require.Empty(t, first.publications, "attaching an updater does not initialize absent policy")
	m.handleUpdate(&management.FilterUpdate{Snapshot: true})
	require.True(t, first.initialized)
	require.Equal(t, []bool{true}, first.publications)
	second := &initializedApplicationUpdater{}
	m.SetApplicationFilterUpdater(second)
	require.Equal(t, []bool{true}, second.publications)
}
func TestIncrementalUpdateCannotInitializePolicy(t *testing.T) {
	for _, operation := range []management.FilterUpdateType{management.FilterUpdateType_UPDATE_ADD, management.FilterUpdateType_UPDATE_MODIFY, management.FilterUpdateType_UPDATE_DELETE} {
		m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
		updater := &initializedApplicationUpdater{}
		m.SetApplicationFilterUpdater(updater)
		m.handleUpdate(&management.FilterUpdate{UpdateType: operation, Filter: effectiveRule("selector")})
		require.Empty(t, updater.publications)
		require.False(t, m.initialApplied)
		require.Empty(t, m.GetFilters())
	}
}
func TestFailedInitialCaptureNeverPublishesEmptyFallback(t *testing.T) {
	updater := &initializedApplicationUpdater{}
	restarter := &failingInitialRestarter{observe: func() { require.False(t, updater.initialized) }}
	m := New("edge", restarter, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	require.Error(t, m.SetInitialFilters([]*management.Filter{applicationBPF("bpf", "udp")}))
	require.Empty(t, updater.publications)
	require.False(t, m.initialApplied)
	late := &initializedApplicationUpdater{}
	m.SetApplicationFilterUpdater(late)
	require.Empty(t, late.publications)
}
