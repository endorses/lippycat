//go:build tui || all

package components

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEventsHiddenAvailabilityDefersDetailFormatting(t *testing.T) {
	for _, mode := range []string{"virtual", "inspected", "offline"} {
		t.Run(mode, func(t *testing.T) {
			view := NewEventsView()
			kindCalls := 0
			item := EventItem{Event: detailProjectionCountingEvent{
				Event: dnsEvent("selected", "example.org"), kindCalls: &kindCalls,
			}, ArrivalSequence: 1}
			view.SetEvents([]EventItem{item})
			switch mode {
			case "virtual":
				view.EnableVirtualEvents(1)
				view.SetVirtualWindow(1, 0, []EventItem{item})
				view.SetVirtualDetail(&item)
			case "inspected":
				view.SetInspecting(true)
			case "offline":
				view.SetOfflinePacketNavigation(true)
			}
			view.SetRelatedPacketsAvailable(true)
			// A five-line timeline has no data rows, isolating detail formatting.
			view.PrepareLayout(100, 5, 77, 16)
			view.ScrollDetailsToBottom()
			_, _, offset := view.DetailsScrollState()
			require.Positive(t, offset)
			preparedCalls := kindCalls
			prepared := view.RenderDetails(77, 16, false)
			view.SetRelatedPacketsAvailable(false)
			view.PrepareLayout(100, 5, 0, 0)
			require.Equal(t, prepared, view.RenderDetails(77, 16, false))
			require.Equal(t, preparedCalls, kindCalls, "hidden availability changes must only invalidate presentation")
			view.PrepareLayout(100, 5, 77, 16)
			require.Greater(t, kindCalls, preparedCalls)
			_, _, after := view.DetailsScrollState()
			require.Equal(t, offset, after, "the same detail retains its reading position")
		})
	}
}
