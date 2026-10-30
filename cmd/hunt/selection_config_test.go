//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestNoFilterPolicySourcesAndExplicitAllowMigration(t *testing.T) {
	const environment = "LIPPYCAT_HUNTER_NO_FILTER_POLICY"
	t.Setenv(environment, "")
	require.NoError(t, os.Unsetenv(environment))
	for _, yaml := range []string{"{}\n", "hunter:\n  no_filter_policy: allow\n", "hunter:\n  no_filter_policy: deny\n", "hunter:\n  no_filter_policy: null\n", "hunter:\n  no_filter_policy: false\n", "hunter:\n  no_filter_policy: 0\n", "hunter:\n  no_filter_policy: ''\n", "hunter: null\n"} {
		t.Run(yaml, func(t *testing.T) {
			v := viper.New()
			flags := pflag.NewFlagSet("policy", pflag.ContinueOnError)
			flags.String("no-filter-policy", "deny", "")
			path := filepath.Join(t.TempDir(), "policy.yaml")
			require.NoError(t, os.WriteFile(path, []byte(yaml), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(v, path))
			value, err := resolveHunterNoFilterPolicy(v, flags)
			switch yaml {
			case "{}\n", "hunter:\n  no_filter_policy: deny\n":
				require.NoError(t, err)
				require.Equal(t, "deny", value)
			case "hunter:\n  no_filter_policy: allow\n":
				require.NoError(t, err)
				require.Equal(t, "allow", value)
			default:
				require.Error(t, err)
			}
			t.Setenv("LIPPYCAT_HUNTER_NO_FILTER_POLICY", "allow")
			value, err = resolveHunterNoFilterPolicy(v, flags)
			require.NoError(t, err)
			require.Equal(t, "allow", value, "explicit valid environment overrides the lower-priority leaf")
			t.Setenv("LIPPYCAT_HUNTER_NO_FILTER_POLICY", "invalid")
			_, err = resolveHunterNoFilterPolicy(v, flags)
			require.Error(t, err)
			require.NoError(t, flags.Set("no-filter-policy", "deny"))
			value, err = resolveHunterNoFilterPolicy(v, flags)
			require.NoError(t, err)
			require.Equal(t, "deny", value)
		})
	}
}
