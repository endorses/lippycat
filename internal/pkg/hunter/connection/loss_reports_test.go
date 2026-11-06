//go:build hunter || all

package connection

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/stretchr/testify/require"
)

func TestLossReportNegotiationRejectsMalformedSelectionBeforePolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		version    uint32
		generation []byte
	}{
		{"unknown", 2, make([]byte, 32)},
		{"contradictory_legacy", 0, make([]byte, 32)},
		{"missing_generation", 1, nil},
		{"short_generation", 1, make([]byte, 31)},
		{"packet_mode_contradiction", 1, make([]byte, 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, client := newLegacyProcessorManager("packets", false)
			client.response.LossReportVersion = tc.version
			client.response.LossReportGeneration = tc.generation
			require.Error(t, manager.register())
			require.Equal(t, eventloss.Version, client.request.EventForwarding.LossReportVersion)
			require.Nil(t, manager.registration, "a malformed receipt profile cannot publish tentative registration")
		})
	}
}
