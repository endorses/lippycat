package destinationaccess

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIntentSeparatesOmissionFromEnableRequest(t *testing.T) {
	for _, intent := range []Intent{{}, {Mode: Enabled}, {Mode: Enabled, Explicit: true}, {Mode: Blocked, Explicit: true}} {
		require.NoError(t, intent.Validate())
	}
	require.Equal(t, Enabled, (Intent{}).EffectiveMode())
	for _, intent := range []Intent{{Explicit: true}, {Mode: Blocked}, {Mode: "ENABLED", Explicit: true}, {Mode: " enabled", Explicit: true}} {
		require.Error(t, intent.Validate())
	}
}
