//go:build tap || all

package tap

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapResourceFlags(v *viper.Viper) *pflag.FlagSet {
	f := pflag.NewFlagSet("resources", pflag.ContinueOnError)
	for _, setting := range []cmdutil.CountSetting{tapBufferSetting, tapSIPSetting, tapBatchSetting, tapBatchTimeoutSetting, tapKernelBufferSetting} {
		target := new(int)
		cmdutil.RegisterCountFlag(f, target, setting, "", "test")
	}
	if err := bindTapResourceSettings(v, f); err != nil {
		panic(err)
	}
	return f
}

func TestTapResourcesStrictTypedSourcesAndPrecedence(t *testing.T) {
	for _, setting := range []cmdutil.CountSetting{tapBufferSetting, tapSIPSetting, tapBatchSetting, tapBatchTimeoutSetting, tapKernelBufferSetting} {
		t.Run(setting.Key, func(t *testing.T) {
			for _, bad := range []string{"null", "true", "1.5", "[]", "{}", "'1MiB'", "'1e3'", "18446744073709551616"} {
				t.Run(bad, func(t *testing.T) {
					v := viper.New()
					v.SetConfigType("yaml")
					text := setting.Key + ": " + bad
					if strings.HasPrefix(setting.Key, "tap.") {
						text = "tap:\n  " + strings.TrimPrefix(setting.Key, "tap.") + ": " + bad
					}
					path := filepath.Join(t.TempDir(), "config.yaml")
					require.NoError(t, os.WriteFile(path, []byte(text), 0600))
					require.NoError(t, cmdutil.LoadConfigFile(v, path))
					flags := tapResourceFlags(v)
					_, err := resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
					require.ErrorContains(t, err, setting.Key)
					t.Setenv(setting.Environment, "19")
					config, err := resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
					require.NoError(t, err)
					require.Positive(t, config.BatchSize)
					t.Setenv(setting.Environment, "bad")
					require.NoError(t, flags.Set(setting.Flag, "0008"))
					require.Equal(t, "8", flags.Lookup(setting.Flag).Value.String())
					config, err = resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
					require.NoError(t, err)
					switch setting.Key {
					case tapBufferSetting.Key:
						require.Equal(t, 8, config.BufferSize)
					case tapSIPSetting.Key:
						require.Equal(t, 8, config.SIPBufferSize)
					case tapBatchSetting.Key:
						require.Equal(t, 8, config.BatchSize)
					case tapBatchTimeoutSetting.Key:
						require.Equal(t, 8*time.Millisecond, config.BatchTimeout)
					}
				})
			}
			for _, bad := range []string{"", "1.5", " 1", "0x10", "18446744073709551616"} {
				t.Setenv(setting.Environment, bad)
				_, err := resolveTapResourcesFrom(viper.New(), nil, source.LocalSourceConfig{})
				require.ErrorContains(t, err, setting.Key)
			}
		})
	}
}

func TestTapResourcesExplicitSentinelsAndOverflow(t *testing.T) {
	for _, setting := range []cmdutil.CountSetting{tapBufferSetting, tapBatchSetting, tapBatchTimeoutSetting} {
		t.Run(setting.Key, func(t *testing.T) {
			v := viper.New()
			flags := tapResourceFlags(v)
			require.Error(t, flags.Set(setting.Flag, "-0"))
			require.Error(t, flags.Set(setting.Flag, "+1"))
			require.NoError(t, flags.Set(setting.Flag, "0"))
			_, err := resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
			require.ErrorContains(t, err, setting.Key)
		})
	}
	v := viper.New()
	flags := tapResourceFlags(v)
	require.NoError(t, flags.Set(tapSIPSetting.Flag, "0"))
	require.NoError(t, flags.Set(tapKernelBufferSetting.Flag, "-1"))
	c, err := resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
	require.NoError(t, err)
	require.Zero(t, c.SIPBufferSize)
	if strconv.IntSize == 64 {
		require.NoError(t, flags.Set(tapKernelBufferSetting.Flag, fmt.Sprint(int64(math.MaxInt32)+1)))
		_, err = resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
		require.ErrorContains(t, err, "pcap_buffer_size")
	} else {
		require.Error(t, flags.Set(tapKernelBufferSetting.Flag, fmt.Sprint(int64(math.MaxInt32)+1)))
	}
	require.NoError(t, flags.Set(tapKernelBufferSetting.Flag, "0"))
	if strconv.IntSize == 64 {
		require.NoError(t, flags.Set(tapBatchTimeoutSetting.Flag, fmt.Sprint(int64(math.MaxInt64)/int64(time.Millisecond)+1)))
		_, err = resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
		require.ErrorContains(t, err, tapBatchTimeoutSetting.Key)
	} else {
		require.Error(t, flags.Set(tapBatchTimeoutSetting.Flag, fmt.Sprint(int64(math.MaxInt64)/int64(time.Millisecond)+1)))
	}
	require.NoError(t, flags.Set(tapBatchTimeoutSetting.Flag, "100"))
	require.NoError(t, flags.Set(tapBatchSetting.Flag, fmt.Sprint(int(^uint(0)>>1))))
	_, err = resolveTapResourcesFrom(v, flags, source.LocalSourceConfig{})
	require.ErrorContains(t, err, "batch_size")
}

func TestTapResourcesRejectBeforeRuntimeEffects(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	root := filepath.Join(t.TempDir(), "uncreated")
	viper.Set("tap.batch_size", -1)
	viper.Set("tap.debug_listen", "0.0.0.0:0")
	viper.Set("tap.filter_file", filepath.Join(root, "filters.yaml"))
	require.ErrorContains(t, TapCmd.PersistentPreRunE(TapCmd, nil), "tap.batch_size")
	_, err := os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
	*viper.GetViper() = previous
	config := processor.Config{FilterFile: filepath.Join(root, "filters.yaml")}
	_, err = newTapRuntime(config, "", protocolcatalog.MustLookup("generic"), tapRuntimeHooks{ConfigureSourceConfig: func(c *source.LocalSourceConfig) { c.BatchSize = -1 }})
	require.ErrorContains(t, err, "batch_size")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
}
