//go:build cli || all

package http

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCLIOutputDoesNotManufactureResponseAssociation(t *testing.T) {
	previousParser, previousTracker, previousAggregator, previousFilter := httpParser, httpTracker, httpAggregator, httpContentFilter
	t.Cleanup(func() {
		httpParser, httpTracker, httpAggregator, httpContentFilter = previousParser, previousTracker, previousAggregator, previousFilter
	})
	httpParser = NewParser()
	httpTracker = NewRequestTracker(DefaultTrackerConfig())
	defer httpTracker.Close()
	httpAggregator = NewRequestAggregator(10)
	httpContentFilter = nil
	// A stale display-only queue must not acquire a response that capture order
	// explicitly left unassociated. IPv6/session formatting cannot create keys.
	httpTracker.TrackRequest("10.0.0.1", "10.0.0.2", "", "", &types.HTTPMetadata{Type: "request", Method: "GET", Host: "stale.test"})
	response := &types.HTTPMetadata{Type: "response", IsServer: true, StatusCode: 204}
	(&cliHTTPHandler{quietMode: true}).HandleHTTPMessage(response, "2001:db8::1:1234-2001:db8::2:80", ownedHTTPNet.Reverse())
	require.False(t, response.CorrelatedResponse)
	require.Empty(t, response.Host)
	require.EqualValues(t, 1, httpTracker.Stats().UncorrelatedCount)
	require.EqualValues(t, 1, httpTracker.Stats().PendingCount)
}
