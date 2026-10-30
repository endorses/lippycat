//go:build processor || all

package process

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSecurityValidationPrecedesDebugListener(t *testing.T) {
	previous := *viper.GetViper()
	previousFlags := filterStoreFlags
	t.Cleanup(func() { *viper.GetViper() = previous; filterStoreFlags = previousFlags })
	for _, tc := range []struct{ yaml, production, want string }{
		{"insecure: SECRET-invalid", "", "processor.insecure must be true or false"},
		{"insecure: null", "", "processor.insecure must be true or false"},
		{"tls:\n    client_auth: 1", "", "processor.tls.client_auth must be true or false"},
		{"insecure: true", "TRUE", "does not allow --insecure"},
		{"insecure: false", "SECRET-production", "LIPPYCAT_PRODUCTION"},
	} {
		viper.Reset()
		t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
		filterStoreFlags = pflag.NewFlagSet("security", pflag.ContinueOnError)
		var insecure, other bool
		cmdutil.RegisterSecurityBoolFlag(filterStoreFlags, &insecure, "insecure", "processor.insecure", "test")
		cmdutil.RegisterSecurityBoolFlag(filterStoreFlags, &other, "tls-client-auth", "processor.tls.client_auth", "test")
		path := filepath.Join(t.TempDir(), "security.yaml")
		require.NoError(t, os.WriteFile(path, []byte("processor:\n  "+tc.yaml+"\n  debug_listen: 0.0.0.0:0\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
		err := ProcessCmd.PreRunE(ProcessCmd, nil)
		require.ErrorContains(t, err, tc.want)
		require.NotContains(t, err.Error(), "SECRET")
		require.NotContains(t, err.Error(), "debug", "security must fail before debug listener validation")
	}
}
