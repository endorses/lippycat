//go:build hunter || all

package filtering

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

type recordingRestarter struct {
	calls   int
	filters [][]*management.Filter
}

func (r *recordingRestarter) Restart(filters []*management.Filter) error {
	r.calls++
	r.filters = append(r.filters, append([]*management.Filter(nil), filters...))
	return nil
}

func (r *recordingRestarter) ApplyInitialFilters(filters []*management.Filter) error {
	r.calls++
	r.filters = append(r.filters, append([]*management.Filter(nil), filters...))
	return nil
}

type noopDisconnectMarker struct{}

func (noopDisconnectMarker) MarkDisconnected() {}

type recordingApplicationUpdater struct {
	calls   int
	filters [][]*management.Filter
}

type recordingPolicyCoordinator struct{ calls int }

func (c *recordingPolicyCoordinator) ApplyPolicyChange(apply func() error) error {
	c.calls++
	return apply()
}

func (u *recordingApplicationUpdater) UpdateFilters(filters []*management.Filter) {
	u.calls++
	u.filters = append(u.filters, append([]*management.Filter(nil), filters...))
}

func TestModifyIsIdempotentUpsertForApplicationFilters(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	manager := New("hunter-b", restarter, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	coordinator := &recordingPolicyCoordinator{}
	manager.SetPolicyChangeCoordinator(coordinator)

	filter := &management.Filter{Enabled: true,
		Id:      "retargeted-filter",
		Type:    management.FilterType_FILTER_SIP_USER,
		Pattern: "alice@example.com",
	}
	modify := &management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_MODIFY,
		Filter:     filter,
	}

	// A hunter newly included in the target scope receives MODIFY despite not
	// having seen the original ADD. It must install the filter immediately.
	require.NoError(t, manager.SetInitialFilters(nil))
	updater.calls = 0
	updater.filters = nil

	manager.handleUpdate(modify)
	require.Len(t, manager.GetFilters(), 1)
	require.Equal(t, filter, manager.GetFilters()[0])
	require.Equal(t, 1, updater.calls)
	require.Equal(t, 1, restarter.calls)
	require.Equal(t, 1, coordinator.calls)

	// Replaying the same update is a no-op: no duplicate and no rebuild.
	manager.handleUpdate(modify)
	require.Len(t, manager.GetFilters(), 1)
	require.Equal(t, 1, updater.calls)
	require.Equal(t, 1, restarter.calls)
	require.Equal(t, 1, coordinator.calls)

	changed := &management.Filter{Enabled: true,
		Id:      filter.Id,
		Type:    filter.Type,
		Pattern: "bob@example.com",
	}
	manager.handleUpdate(&management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_MODIFY,
		Filter:     changed,
	})
	require.Len(t, manager.GetFilters(), 1)
	require.Equal(t, changed, manager.GetFilters()[0])
	require.Equal(t, 2, updater.calls)
	require.Equal(t, 2, restarter.calls)
	require.Equal(t, 2, coordinator.calls)
}

func TestModifyBPFToRADIUSRestartsCapture(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	manager := New("hunter", restarter, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	require.NoError(t, manager.SetInitialFilters(nil))
	updater.calls = 0
	updater.filters = nil

	manager.handleUpdate(&management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_ADD,
		Filter:     &management.Filter{Id: "shared", Type: management.FilterType_FILTER_BPF, Pattern: "tcp", Enabled: true},
	})
	require.Equal(t, 1, restarter.calls)

	replacement := &management.Filter{Id: "shared", Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice", Enabled: true, Revision: 1}
	update := &management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_MODIFY, Filter: replacement}
	manager.handleUpdate(update)
	require.Equal(t, 2, restarter.calls, "replacing BPF must remove the old capture restriction")
	require.Equal(t, []*management.Filter{replacement}, restarter.filters[1])
	require.Equal(t, 2, updater.calls)
	require.Equal(t, []*management.Filter{replacement}, updater.filters[1])
	manager.handleUpdate(update)
	require.Equal(t, 2, restarter.calls, "replayed replacement must remain idempotent")
	require.Equal(t, 2, updater.calls)

	bpf := &management.Filter{Id: "shared", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true, Revision: 2}
	manager.handleUpdate(&management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_MODIFY, Filter: bpf})
	require.Equal(t, 3, restarter.calls)
	require.Equal(t, []*management.Filter{bpf}, restarter.filters[2])
	require.Equal(t, 3, updater.calls, "switching back to BPF must remove the RADIUS matcher")
	require.Equal(t, []*management.Filter{bpf}, updater.filters[2])
}

func TestModifyUpsertCoversCPU_GPUCapableAndLIFilterTypes(t *testing.T) {
	tests := []struct {
		name       string
		filterType management.FilterType
		pattern    string
	}{
		{name: "CPU IP filter", filterType: management.FilterType_FILTER_IP_ADDRESS, pattern: "192.0.2.10"},
		{name: "GPU-capable SIP filter", filterType: management.FilterType_FILTER_SIP_USER, pattern: "alice"},
		// LI tasks are represented on hunters by the ordinary optimized filter
		// types; they deliberately have no separate update semantics.
		{name: "LI phone target", filterType: management.FilterType_FILTER_PHONE_NUMBER, pattern: "15551234567"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			updater := &recordingApplicationUpdater{}
			manager := New("hunter", &recordingRestarter{}, noopDisconnectMarker{})
			manager.SetApplicationFilterUpdater(updater)
			filter := &management.Filter{Enabled: true, Id: "li-or-admin-filter", Type: tt.filterType, Pattern: tt.pattern}
			update := &management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_MODIFY, Filter: filter}

			require.NoError(t, manager.SetInitialFilters(nil))
			updater.calls = 0
			updater.filters = nil

			manager.handleUpdate(update)
			manager.handleUpdate(update)

			require.Equal(t, []*management.Filter{filter}, manager.GetFilters())
			require.Equal(t, 1, updater.calls, "replayed MODIFY must not rebuild application/GPU state")
		})
	}
}

func TestModifyUpsertRebuildsBPFStateOncePerEffectiveChange(t *testing.T) {
	restarter := &recordingRestarter{}
	manager := New("hunter-b", restarter, noopDisconnectMarker{})
	coordinator := &recordingPolicyCoordinator{}
	manager.SetPolicyChangeCoordinator(coordinator)
	filter := &management.Filter{Enabled: true,
		Id:      "gpu-capable-filter",
		Type:    management.FilterType_FILTER_BPF,
		Pattern: "udp port 5060",
	}
	modify := &management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_MODIFY,
		Filter:     filter,
	}

	require.NoError(t, manager.SetInitialFilters(nil))

	manager.handleUpdate(modify)
	require.Len(t, manager.GetFilters(), 1)
	require.Equal(t, 1, restarter.calls)
	require.Equal(t, 1, coordinator.calls)

	manager.handleUpdate(modify)
	require.Len(t, manager.GetFilters(), 1)
	require.Equal(t, 1, restarter.calls)
	require.Equal(t, 1, coordinator.calls)

	manager.handleUpdate(&management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_DELETE,
		Filter:     filter,
	})
	require.Empty(t, manager.GetFilters())
	require.Equal(t, 2, restarter.calls)
	require.Equal(t, 2, coordinator.calls)

	// Replayed deletion is harmless and does not rebuild state again.
	manager.handleUpdate(&management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_DELETE,
		Filter:     filter,
	})
	require.Equal(t, 2, restarter.calls)
	require.Equal(t, 2, coordinator.calls)
}

func TestChangedReconnectFiltersUsePolicyCoordinator(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	coordinator := &recordingPolicyCoordinator{}
	manager := New("hunter", restarter, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	manager.SetPolicyChangeCoordinator(coordinator)
	first := []*management.Filter{{Enabled: true, Id: "one", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}}
	second := []*management.Filter{{Enabled: true, Id: "one", Type: management.FilterType_FILTER_SIP_USER, Pattern: "bob"}}
	require.NoError(t, manager.SetInitialFilters(first))
	require.Equal(t, 1, updater.calls)
	require.NoError(t, manager.SetInitialFilters(first))
	manager.ApplyPendingInitial()
	require.Zero(t, coordinator.calls)
	require.NoError(t, manager.SetInitialFilters(second))
	require.Equal(t, first, manager.GetFilters(), "changed reconnect policy must remain pending until the transport is running")
	manager.ApplyPendingInitial()
	require.Equal(t, 1, coordinator.calls)
	require.Equal(t, 1, restarter.calls)
	require.Equal(t, second, manager.GetFilters())
}

func TestInitialBPFFiltersReplaceRunningCaptureWithoutPolicyRotation(t *testing.T) {
	restarter := &recordingRestarter{}
	coordinator := &recordingPolicyCoordinator{}
	manager := New("hunter", restarter, noopDisconnectMarker{})
	manager.SetPolicyChangeCoordinator(coordinator)
	filters := []*management.Filter{{Enabled: true, Id: "initial-bpf", Type: management.FilterType_FILTER_BPF, Pattern: "udp port 53"}}

	require.NoError(t, manager.SetInitialFilters(filters))
	require.Equal(t, 1, restarter.calls)
	require.Equal(t, filters, restarter.filters[0])
	require.Zero(t, coordinator.calls, "the unused initial event session must not rotate")
}

func TestIncrementalUpsertKeepsDesiredIDsUnique(t *testing.T) {
	updater := &recordingApplicationUpdater{}
	manager := New("hunter", &recordingRestarter{}, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	old := &management.Filter{Enabled: true, Id: "same", Type: management.FilterType_FILTER_SIP_USER, Pattern: "old"}
	require.NoError(t, manager.SetInitialFilters([]*management.Filter{old, old}))
	require.Equal(t, 1, manager.GetFilterCount())
	manager.handleUpdate(&management.FilterUpdate{
		UpdateType: management.FilterUpdateType_UPDATE_MODIFY,
		Filter:     &management.Filter{Enabled: true, Id: "same", Type: management.FilterType_FILTER_SIP_USER, Pattern: "new"},
	})
	require.Len(t, manager.GetFilters(), 1)
	require.Len(t, manager.desiredFilters, 1)
	require.Equal(t, "new", manager.GetFilters()[0].Pattern)
	require.Equal(t, 2, updater.calls)
}

func TestInvalidUpdateIsNoOp(t *testing.T) {
	restarter := &recordingRestarter{}
	manager := New("hunter", restarter, noopDisconnectMarker{})

	require.NotPanics(t, func() { manager.handleUpdate(nil) })
	require.NotPanics(t, func() { manager.handleUpdate(&management.FilterUpdate{}) })
	require.Empty(t, manager.GetFilters())
	require.Zero(t, restarter.calls)
}

func TestEmptyReconnectPolicyUsesCoordinator(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	coordinator := &recordingPolicyCoordinator{}
	manager := New("hunter", restarter, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	manager.SetPolicyChangeCoordinator(coordinator)
	initial := []*management.Filter{{Revision: 1, Enabled: true, Id: "radius", Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice"}}
	require.NoError(t, manager.SetInitialFilters(initial))
	require.Equal(t, 1, restarter.calls)
	require.NoError(t, manager.SetInitialFilters(nil))
	require.Equal(t, initial, manager.GetFilters())
	manager.ApplyPendingInitial()
	require.Empty(t, manager.GetFilters())
	require.Empty(t, updater.filters[len(updater.filters)-1])
	require.Equal(t, 1, coordinator.calls)
	require.Equal(t, 2, restarter.calls)
}

func TestSnapshotPolicyUsesCoordinator(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	coordinator := &recordingPolicyCoordinator{}
	manager := New("hunter", restarter, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	manager.SetPolicyChangeCoordinator(coordinator)
	initial := []*management.Filter{{Enabled: true, Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}}
	require.NoError(t, manager.SetInitialFilters(initial))
	manager.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: initial})
	require.Zero(t, coordinator.calls)
	manager.handleUpdate(&management.FilterUpdate{Snapshot: true})
	require.Empty(t, manager.GetFilters())
	require.Equal(t, 1, coordinator.calls)
	require.Equal(t, 1, restarter.calls)
}

func TestSourceFilterConstraintRejectsInitialAndHotUpdates(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	manager := New("hunter", restarter, noopDisconnectMarker{})
	manager.SetApplicationFilterUpdater(updater)
	manager.SetFilterValidator(func(filters []*management.Filter) error {
		for _, filter := range filters {
			if filter.Type == management.FilterType_FILTER_IP_ADDRESS {
				return errors.New("independent selector conflicts with source policy")
			}
		}
		return nil
	})
	selected := &management.Filter{Id: "target", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "alice"}
	broad := &management.Filter{Id: "broad", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.0/24"}
	require.Error(t, manager.SetInitialFilters([]*management.Filter{broad}))
	require.Empty(t, manager.GetFilters())
	require.Zero(t, updater.calls)
	require.NoError(t, manager.SetInitialFilters([]*management.Filter{selected}))
	require.Len(t, manager.GetFilters(), 1)
	manager.handleUpdate(&management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_ADD, Filter: broad})
	require.Equal(t, []*management.Filter{selected}, manager.GetFilters())
	require.Equal(t, 1, updater.calls)
	manager.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: []*management.Filter{broad}})
	require.Equal(t, []*management.Filter{selected}, manager.GetFilters())
	require.Equal(t, 1, updater.calls)
}
