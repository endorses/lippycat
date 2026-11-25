package smsconfig

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func strictSMSFixture(t *testing.T, prefix string) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	v.SetEnvPrefix("LIPPYCAT")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	cmd := &cobra.Command{Use: "voip"}
	require.NoError(t, RegisterFlags(cmd, v, prefix))
	return v, cmd
}

func TestSMSStrictAllLeavesAndParents(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.sms", "tap.voip.sms"} {
		for _, name := range []string{"max_assemblies", "max_bytes", "max_segments", "max_pending_messages", "max_pending_bytes", "lifetime", "keywords", "keywords_file"} {
			for _, raw := range []any{nil, true, []any{1}, map[string]any{"invalid": 1}} {
				t.Run(prefix+"/"+name+"/"+fmt.Sprintf("%T", raw), func(t *testing.T) {
					v, cmd := strictSMSFixture(t, prefix)
					v.Set(prefix, map[string]any{name: raw})
					_, err := ReadConfig(v, prefix, cmd.Flags())
					require.ErrorContains(t, err, prefix+"."+name)
				})
			}
		}
		for _, raw := range []any{nil, true, "SECRET", []any{}} {
			v, cmd := strictSMSFixture(t, prefix)
			v.Set(prefix, raw)
			_, err := ReadConfig(v, prefix, cmd.Flags())
			require.ErrorContains(t, err, prefix)
			require.NotContains(t, err.Error(), "SECRET")
		}
	}
}

func TestSMSStrictCountsDurationsAndExplicitEmpty(t *testing.T) {
	for _, name := range []string{"max_assemblies", "max_bytes", "max_pending_messages", "max_pending_bytes", "max_segments"} {
		for _, raw := range []any{0, -1, 1.0, 1.5, "+1", "-1", " 1", "0x10", uint64(math.MaxUint64)} {
			v, cmd := strictSMSFixture(t, "hunter.voip.sms")
			v.Set("hunter.voip.sms."+name, raw)
			_, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
			require.ErrorContains(t, err, name)
		}
	}
	for _, raw := range []any{0, 1, true, 0.5, "0s", "-1ns", "0.1ns", "2562048h", time.Duration(0)} {
		v, cmd := strictSMSFixture(t, "hunter.voip.sms")
		v.Set("hunter.voip.sms.lifetime", raw)
		_, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
		require.ErrorContains(t, err, "lifetime")
	}
	v, cmd := strictSMSFixture(t, "hunter.voip.sms")
	v.Set("hunter.voip.sms", map[string]any{"max_bytes": uint64(^uint(0) >> 1), "max_segments": "0255", "lifetime": time.Nanosecond, "keywords": []string{}, "keywords_file": ""})
	config, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, int(^uint(0)>>1), config.Assembly.MaxBytes)
	require.Equal(t, 255, config.Assembly.MaxSegments)
	require.Equal(t, time.Nanosecond, config.Assembly.Lifetime)
	require.Empty(t, config.Keywords)
	v.Set("hunter.voip.sms.max_segments", 256)
	_, err = ReadConfig(v, "hunter.voip.sms", cmd.Flags())
	require.ErrorContains(t, err, "255")
}

func TestSMSStrictSelectedYAMLOverridesAndDetachedFiles(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.sms", "tap.voip.sms"} {
		t.Run(prefix, func(t *testing.T) {
			v, cmd := strictSMSFixture(t, prefix)
			root := strings.Split(prefix, ".")[0]
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(root+":\n  voip:\n    sms:\n      max_bytes: null\n      keywords: null\n      keywords_file: null\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(v, path))
			_, err := ReadConfig(v, prefix, cmd.Flags())
			require.ErrorContains(t, err, "max_bytes")
			t.Setenv("LIPPYCAT_"+strings.ToUpper(strings.ReplaceAll(prefix, ".", "_"))+"_MAX_BYTES", "002048")
			require.NoError(t, cmd.Flags().Set("sms-keywords", ""))
			require.NoError(t, cmd.Flags().Set("sms-keywords-file", ""))
			config, err := ReadConfig(v, prefix, cmd.Flags())
			require.NoError(t, err)
			require.Equal(t, 2048, config.Assembly.MaxBytes)
			require.Empty(t, config.Keywords)
			// A native higher-priority object replaces selected-file null leaves.
			v.Set(prefix, map[string]any{"max_bytes": 4096, "keywords": []string{"typed"}, "keywords_file": ""})
			require.NoError(t, cmd.Flags().Set("sms-keywords", "cli"))
			config, err = ReadConfig(v, prefix, cmd.Flags())
			require.NoError(t, err)
			require.Equal(t, 4096, config.Assembly.MaxBytes)
			require.Equal(t, []string{"cli"}, config.Keywords)
			cmd.Flags().Lookup("sms-keywords").Changed = false
			cmd.Flags().Lookup("sms-keywords-file").Changed = false
			filename := filepath.Join(t.TempDir(), "keywords")
			require.NoError(t, os.WriteFile(filename, []byte("loaded\n"), 0600))
			keywords := []string{"original"}
			v.Set(prefix, map[string]any{"keywords": keywords, "keywords_file": filename})
			config, err = ReadConfig(v, prefix, cmd.Flags())
			require.NoError(t, err)
			keywords[0] = "mutated"
			require.NoError(t, os.WriteFile(filename, []byte("changed\n"), 0600))
			require.Equal(t, []string{"original", "loaded"}, config.Keywords)
		})
	}
}

func TestSMSStrictKeywordTypesCSVAndFileOrdering(t *testing.T) {
	for _, raw := range []any{42, true, []any{"valid", 42}, "one\ntwo", "\"unterminated", []string{string([]byte{0xff})}} {
		v, cmd := strictSMSFixture(t, "hunter.voip.sms")
		v.Set("hunter.voip.sms.keywords", raw)
		_, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
		require.ErrorContains(t, err, "keywords")
	}
	for _, raw := range []any{42, true, "SECRET\x00invalid"} {
		v, cmd := strictSMSFixture(t, "hunter.voip.sms")
		v.Set("hunter.voip.sms.keywords_file", raw)
		_, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
		require.ErrorContains(t, err, "keywords_file")
		require.NotContains(t, err.Error(), "SECRET")
	}
	v, cmd := strictSMSFixture(t, "hunter.voip.sms")
	v.Set("hunter.voip.sms.keywords_file", "/missing/SECRET")
	v.Set("hunter.voip.sms.max_bytes", 1.0)
	_, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
	require.ErrorContains(t, err, "max_bytes")
	require.NotContains(t, err.Error(), "SECRET")
	v.Set("hunter.voip.sms.max_bytes", 1)
	_, err = ReadConfig(v, "hunter.voip.sms", cmd.Flags())
	require.ErrorContains(t, err, "keywords_file")
	v.Set("hunter.voip.sms.keywords_file", "")
	v.Set("hunter.voip.sms.keywords", "\"hello, world\", second")
	config, err := ReadConfig(v, "hunter.voip.sms", cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []string{"hello, world", "second"}, config.Keywords)
}
