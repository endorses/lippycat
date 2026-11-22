//go:build hunter || all

package connection

import (
	"fmt"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestRegistrationSensitiveEnrichmentUsesOwnedSnapshot(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			manager, client := newLegacyProcessorManager("packets", false)
			manager.config.IncludeHTTPHeaders = enabled
			viper.Set("logs.include_http_headers", !enabled)
			require.NoError(t, manager.register())
			require.NotNil(t, client.request.EventForwarding)
			require.Equal(t, enabled, client.request.EventForwarding.SensitiveEnrichment)
		})
	}
}
