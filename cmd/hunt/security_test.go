//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterAPIKeyPrecedenceAndValidation(t *testing.T) {
	t.Setenv("LIPPYCAT_HUNTER_API_KEY", "")
	require.NoError(t, os.Unsetenv("LIPPYCAT_HUNTER_API_KEY"))
	t.Setenv("HUNTER.API_KEY", "unprefixed")
	t.Setenv("LIPPYCAT_HUNTER.API_KEY", "dotted")
	v := viper.New()
	v.AutomaticEnv()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("api-key", "", "")
	key, err := resolveHunterAPIKey(v, flags)
	require.NoError(t, err)
	require.Empty(t, key)
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  api_key: ' yaml-secret '\n")))
	key, err = resolveHunterAPIKey(v, flags)
	require.NoError(t, err)
	require.Equal(t, " yaml-secret ", key)
	t.Setenv("LIPPYCAT_HUNTER_API_KEY", "env-secret")
	key, err = resolveHunterAPIKey(v, flags)
	require.NoError(t, err)
	require.Equal(t, "env-secret", key)
	require.NoError(t, flags.Set("api-key", "cli-secret"))
	key, err = resolveHunterAPIKey(v, flags)
	require.NoError(t, err)
	require.Equal(t, "cli-secret", key)

	for _, secret := range []string{"", "sensitive\n", strings.Repeat("sensitive", 513)} {
		require.NoError(t, flags.Set("api-key", secret))
		_, err = resolveHunterAPIKey(v, flags)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "sensitive")
	}
	flags.Lookup("api-key").Changed = false
	t.Setenv("LIPPYCAT_HUNTER_API_KEY", "")
	_, err = resolveHunterAPIKey(v, flags)
	require.Error(t, err, "an explicitly empty environment credential is invalid")
	require.NoError(t, os.Unsetenv("LIPPYCAT_HUNTER_API_KEY"))
	for _, value := range []string{"1234", "false", "[]", "{}", "null", `""`} {
		require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  api_key: "+value+"\n")))
		_, err = resolveHunterAPIKey(v, flags)
		require.ErrorContains(t, err, "printable ASCII")
		require.NotContains(t, err.Error(), "1234")
	}
}
