//go:build hunter || all

package capture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestCaptureBPFUsesOnlyEnabledExactTargetDistributedRules(t *testing.T) {
	active := &management.Filter{Id: "active", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "port 1234", TargetHunters: []string{"hunter"}}
	disabled := &management.Filter{Id: "disabled", Type: management.FilterType_FILTER_BPF, Pattern: "port 9991"}
	other := &management.Filter{Id: "other", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "port 9992", TargetHunters: []string{"hunt*"}}
	local := &management.Filter{Id: "local", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "port 9993", DistributionScope: management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY}
	manager := New(Config{HunterID: "hunter", BaseFilter: "udp"}, t.Context())
	got := manager.buildCombinedBPFFilter([]*management.Filter{nil, active, disabled, other, local})
	require.Contains(t, got, "port 1234")
	require.NotContains(t, got, "999")
	require.Contains(t, got, "udp")
	unknown := New(Config{BaseFilter: "udp"}, t.Context())
	require.Equal(t, "udp", unknown.buildCombinedBPFFilter([]*management.Filter{active}))
}

func TestInvalidCaptureCandidateFailsBeforeBufferSourceOrGenerationSideEffects(t *testing.T) {
	for _, operation := range []string{"start", "restart", "initial"} {
		t.Run(operation, func(t *testing.T) {
			opened := false
			cancelled := false
			manager := New(Config{BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface { opened = true; return nil }}, t.Context())
			manager.captureCancel = func() { cancelled = true }
			manager.captureDone = make(chan struct{})
			invalid := []*management.Filter{nil}
			var err error
			switch operation {
			case "start":
				err = manager.Start(invalid)
			case "restart":
				err = manager.Restart(invalid)
			case "initial":
				err = manager.ApplyInitialFilters(invalid)
			}
			require.Error(t, err)
			require.False(t, opened)
			require.False(t, cancelled)
			require.Nil(t, manager.packetBuffer)
		})
	}
}
