//go:build all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func TestQueuedRADIUSGroupsRetainOriginalParentLifetimes(t *testing.T) {
	for _, change := range []string{"partial", "remove-readd"} {
		t.Run(change, func(t *testing.T) {
			f := newRADIUSLifetimeFixture(t, radius.CorrelatorConfig{})
			require.NoError(t, f.hunter.beginRun())
			defer f.hunter.finishRun()
			generation := f.generation(t)
			generation.manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
			f.send(t, f.packets[0])
			require.Eventually(t, func() bool { return f.hunter.statsCollector.GetMatched() == 1 }, time.Second, time.Millisecond)
			original := f.hunter.filterManager.GetFilters()
			require.NoError(t, generation.manager.ApplySelectionPolicy(func() error {
				if change == "remove-readd" {
					require.NoError(t, f.hunter.applicationFilter.UpdateFiltersChecked(nil))
					return f.hunter.applicationFilter.UpdateFiltersChecked(original)
				}
				var retained []*management.Filter
				for _, filter := range original {
					if filter.Id == "compound" {
						retained = append(retained, filter)
					}
				}
				return f.hunter.applicationFilter.UpdateFiltersChecked(retained)
			}))
			generation.manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
			if change == "remove-readd" {
				require.Eventually(t, func() bool { return f.hunter.statsCollector.GetDropped() == 1 }, time.Second, time.Millisecond)
				require.Empty(t, generation.stream.sent)
			} else {
				packet := radiusLifetimeReceived(t, generation)
				require.Empty(t, packet.MatchedFilterIds)
				require.Len(t, packet.Radius.Direct, 1)
				require.Equal(t, "account-and-line", packet.Radius.Direct[0].CriterionGroupId)
				require.Len(t, packet.Radius.Direct[0].Criteria, 2, "compound AND group remains whole")
			}
		})
	}
}
