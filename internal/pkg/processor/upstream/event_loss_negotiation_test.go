package upstream

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestUpstreamLossReportSelectionIsExactAndModeBound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint32
		token   int
		mode    management.ForwardingMode
		valid   bool
	}{
		{"legacy", 0, 0, management.ForwardingMode_FORWARDING_MODE_EVENTS, true},
		{"legacy token", 0, 32, management.ForwardingMode_FORWARDING_MODE_EVENTS, false},
		{"unknown", 2, 32, management.ForwardingMode_FORWARDING_MODE_EVENTS, false},
		{"missing token", 1, 0, management.ForwardingMode_FORWARDING_MODE_EVENTS, false},
		{"short token", 1, 31, management.ForwardingMode_FORWARDING_MODE_EVENTS, false},
		{"packet mode", 1, 32, management.ForwardingMode_FORWARDING_MODE_PACKETS, false},
		{"events", 1, 32, management.ForwardingMode_FORWARDING_MODE_EVENTS, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := &management.ProcessorRegistrationResponse{LossReportVersion: tc.version, LossReportGeneration: make([]byte, tc.token)}
			generation, err := selectedLossReportGeneration(response, tc.mode)
			if !tc.valid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, len(response.LossReportGeneration), len(generation))
			if len(generation) > 0 {
				generation[0] = 1
				require.Zero(t, response.LossReportGeneration[0])
			}
		})
	}
}
