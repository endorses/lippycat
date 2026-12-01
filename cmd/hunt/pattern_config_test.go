//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func patternConfigFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v, flags := voipConfigFixture(t)
	flags.String(hunterconfig.PatternAlgorithmSetting.Flag, "auto", "")
	flags.Int(hunterconfig.PatternBufferSetting.Flag, 64, "")
	require.NoError(t, bindHunterPatternConfig(v, flags))
	return v, flags
}

func TestHunterPatternAlgorithmSourcesAndRuntimeConfig(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), hunterVoIPFlags
	t.Cleanup(func() { *viper.GetViper() = previous; hunterVoIPFlags = previousFlags })
	v, flags := patternConfigFixture(t)
	algorithm, err := hunterconfig.ResolvePatternConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, gpuaccel.PatternAlgorithmAuto, algorithm)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("voip:\n  pattern_algorithm: aho-corasick\n")))
	algorithm, err = hunterconfig.ResolvePatternConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, gpuaccel.PatternAlgorithmAhoCorasick, algorithm)
	t.Setenv(hunterconfig.PatternAlgorithmSetting.Environment, "linear")
	require.Equal(t, "linear", v.GetString(hunterconfig.PatternAlgorithmSetting.Key), "fresh Viper explicitly binds the environment")
	algorithm, err = hunterconfig.ResolvePatternConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, gpuaccel.PatternAlgorithmLinear, algorithm)
	require.NoError(t, flags.Set(hunterconfig.PatternAlgorithmSetting.Flag, "auto"))
	*viper.GetViper() = *v
	hunterVoIPFlags = flags
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
	require.NoError(t, err)
	require.Equal(t, gpuaccel.PatternAlgorithmAuto, config.PatternAlgorithm, "explicit CLI default overrides lower sources")
	require.NoError(t, flags.Set(hunterconfig.PatternAlgorithmSetting.Flag, "aho-corasick"))
	config, err = buildHunterConfigChecked(protocolHunterConfigSpec("voip", ""))
	require.NoError(t, err)
	require.Equal(t, gpuaccel.PatternAlgorithmAhoCorasick, config.PatternAlgorithm)
}

func TestHunterPatternControlsRejectBeforeResources(t *testing.T) {
	previous, previousFlags, previousCommon := *viper.GetViper(), hunterVoIPFlags, eventPolicyFlags
	t.Cleanup(func() {
		*viper.GetViper() = previous
		hunterVoIPFlags = previousFlags
		eventPolicyFlags = previousCommon
	})
	for _, tc := range []struct{ leaf, raw string }{
		{"pattern_algorithm", "null"}, {"pattern_algorithm", "17"}, {"pattern_algorithm", "true"}, {"pattern_algorithm", "[]"}, {"pattern_algorithm", "{}"}, {"pattern_algorithm", "''"}, {"pattern_algorithm", "PRIVATE-wrong"},
		{"pattern_buffer_mb", "64"}, {"pattern_buffer_mb", "0"}, {"pattern_buffer_mb", "null"}, {"pattern_buffer_mb", "[]"}, {"pattern_buffer_mb", "PRIVATE-wrong"},
	} {
		t.Run(tc.leaf+"/"+tc.raw, func(t *testing.T) {
			v, flags := patternConfigFixture(t)
			*viper.GetViper() = *v
			hunterVoIPFlags = flags
			eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte("voip:\n  "+tc.leaf+": "+tc.raw+"\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.events.spool.dir", filepath.Join(root, "events"))
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			_, err := hunterconfig.ResolvePatternConfig(viper.GetViper(), flags)
			require.ErrorContains(t, err, "voip."+tc.leaf)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), "voip."+tc.leaf)
			require.ErrorContains(t, runVoIPHunt(voipHuntCmd, nil), "voip."+tc.leaf)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			if tc.leaf == "pattern_algorithm" {
				t.Setenv(hunterconfig.PatternAlgorithmSetting.Environment, "linear")
				algorithm, err := hunterconfig.ResolvePatternConfig(viper.GetViper(), flags)
				require.NoError(t, err)
				require.Equal(t, gpuaccel.PatternAlgorithmLinear, algorithm)
				require.NoError(t, flags.Set(hunterconfig.PatternAlgorithmSetting.Flag, "auto"))
				algorithm, err = hunterconfig.ResolvePatternConfig(viper.GetViper(), flags)
				require.NoError(t, err)
				require.Equal(t, gpuaccel.PatternAlgorithmAuto, algorithm)
			}
		})
	}
	for _, text := range []string{"", "AUTO", "PRIVATE-wrong", "false"} {
		t.Run("env/"+text, func(t *testing.T) {
			v, flags := patternConfigFixture(t)
			t.Setenv(hunterconfig.PatternAlgorithmSetting.Environment, text)
			_, err := hunterconfig.ResolvePatternConfig(v, flags)
			require.ErrorContains(t, err, hunterconfig.PatternAlgorithmSetting.Key)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.NoError(t, flags.Set(hunterconfig.PatternAlgorithmSetting.Flag, "auto"))
			_, err = hunterconfig.ResolvePatternConfig(v, flags)
			require.NoError(t, err)
		})
	}
	for _, source := range []string{"environment", "CLI", "programmatic"} {
		t.Run("unsupported/"+source, func(t *testing.T) {
			v, flags := patternConfigFixture(t)
			switch source {
			case "environment":
				t.Setenv(hunterconfig.PatternBufferSetting.Environment, "64")
			case "CLI":
				require.NoError(t, flags.Set(hunterconfig.PatternBufferSetting.Flag, "64"))
			case "programmatic":
				v.Set(hunterconfig.PatternBufferSetting.Key, 64)
			}
			_, err := hunterconfig.ResolvePatternConfig(v, flags)
			require.ErrorContains(t, err, "unsupported")
			require.ErrorContains(t, err, hunterconfig.PatternBufferSetting.Key)
			*viper.GetViper() = *v
			hunterVoIPFlags = flags
			eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.events.spool.dir", filepath.Join(root, "events"))
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), hunterconfig.PatternBufferSetting.Key)
			require.ErrorContains(t, runVoIPHunt(voipHuntCmd, nil), hunterconfig.PatternBufferSetting.Key)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestHunterSharedPatternSettingsApplyOutsideVoIP(t *testing.T) {
	previous, previousFlags, previousCommon := *viper.GetViper(), hunterVoIPFlags, eventPolicyFlags
	t.Cleanup(func() {
		*viper.GetViper() = previous
		hunterVoIPFlags = previousFlags
		eventPolicyFlags = previousCommon
	})
	for _, cmd := range []*cobra.Command{HuntCmd, dnsHuntCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			v, flags := patternConfigFixture(t)
			*viper.GetViper() = *v
			hunterVoIPFlags = flags
			eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
			viper.SetConfigType("yaml")
			require.NoError(t, viper.ReadConfig(strings.NewReader("voip:\n  pattern_algorithm: aho-corasick\n")))
			spec := genericHunterConfigSpec("")
			if cmd != HuntCmd {
				spec = protocolHunterConfigSpec(cmd.Name(), "")
			}
			config, err := buildHunterConfigChecked(spec)
			require.NoError(t, err)
			require.Equal(t, gpuaccel.PatternAlgorithmAhoCorasick, config.PatternAlgorithm)
			t.Setenv(hunterconfig.PatternAlgorithmSetting.Environment, "linear")
			config, err = buildHunterConfigChecked(spec)
			require.NoError(t, err)
			require.Equal(t, gpuaccel.PatternAlgorithmLinear, config.PatternAlgorithm)
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.events.spool.dir", filepath.Join(root, "events"))
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			t.Setenv(hunterconfig.PatternAlgorithmSetting.Environment, "PRIVATE-invalid")
			err = HuntCmd.PersistentPreRunE(cmd, nil)
			require.ErrorContains(t, err, hunterconfig.PatternAlgorithmSetting.Key)
			require.NotContains(t, err.Error(), "PRIVATE")
			t.Setenv(hunterconfig.PatternAlgorithmSetting.Environment, "auto")
			viper.Set(hunterconfig.PatternBufferSetting.Key, 64)
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(cmd, nil), hunterconfig.PatternBufferSetting.Key)
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
