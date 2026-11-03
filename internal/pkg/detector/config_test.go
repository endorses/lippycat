package detector

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestResolveLimitsStrictBoundedSettings(t *testing.T) {
	for _, key := range []string{"max_flows", "max_cache_entries", "max_sip_ip_pairs"} {
		for _, value := range []string{"null", "0", "-1", "true", "1.0", "[]", "{}", "'18446744073709551616'", "'1e3'", "''"} {
			t.Run(key+"="+value, func(t *testing.T) {
				v := viper.New()
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader("detector:\n  "+key+": "+value+"\n")))
				_, err := ResolveLimits(v)
				require.Error(t, err)
			})
		}
	}
	got, err := ResolveLimits(viper.New())
	require.NoError(t, err)
	require.Equal(t, DefaultLimits(), got)
	for _, section := range []string{"null", "false", "'bad'", "[]"} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader("detector: "+section+"\n")))
		_, err := ResolveLimits(v)
		require.Error(t, err, section)
	}
}

func TestResolveLimitsCanonicalEnvironmentPrecedence(t *testing.T) {
	for _, key := range []string{"max_flows", "max_cache_entries", "max_sip_ip_pairs"} {
		t.Run(key, func(t *testing.T) {
			env := "LIPPYCAT_DETECTOR_" + strings.ToUpper(key)
			v := viper.New()
			v.Set("detector."+key, 0)
			t.Setenv(env, "7")
			got, err := ResolveLimits(v)
			require.NoError(t, err)
			switch key {
			case "max_flows":
				require.Equal(t, 7, got.MaxFlows)
			case "max_cache_entries":
				require.Equal(t, 7, got.MaxCacheEntries)
			case "max_sip_ip_pairs":
				require.Equal(t, 7, got.MaxSIPIPPairs)
			}
			for _, bad := range []string{"", "0", "-1", "true", "1.0", "18446744073709551616"} {
				t.Setenv(env, bad)
				_, err := ResolveLimits(v)
				require.Error(t, err)
			}
		})
	}
}

func TestBoundedFactoriesRejectInvalidAndOwnLimits(t *testing.T) {
	limits := Limits{MaxFlows: 2, MaxCacheEntries: 3, MaxSIPIPPairs: 4}
	for _, invalid := range []Limits{{}, {-1, 3, 4}, {2, 0, 4}, {2, 3, -1}} {
		d, err := NewWithConfig(invalid)
		require.Error(t, err)
		require.Nil(t, d)
		d, err = NewWithDefaultSignaturesConfig(invalid)
		require.Error(t, err)
		require.Nil(t, d)
	}
	d, err := NewWithDefaultSignaturesConfig(limits)
	require.NoError(t, err)
	defer d.Shutdown()
	limits.MaxFlows = 99
	require.Equal(t, 2, d.Limits().MaxFlows)
	for i := range 12 {
		key := fmt.Sprint(i)
		d.flows.GetOrCreate(key)
		d.cache.Set(key, nil)
	}
	require.LessOrEqual(t, d.flows.Size(), 2)
	require.LessOrEqual(t, d.cache.Size(), 3)
	require.Equal(t, uint64(4), d.Telemetry().SIPIPPairMaxEntries)
	require.Panics(t, func() { NewWithLimits(0, 1) })
}

func TestSharedFactoryRefusesDifferentLimits(t *testing.T) {
	// Isolate global publication without closing a detector owned by other tests.
	defaultMu.Lock()
	previous := defaultDetector
	defaultDetector = nil
	defaultMu.Unlock()
	t.Cleanup(func() {
		defaultMu.Lock()
		created := defaultDetector
		defaultDetector = previous
		defaultMu.Unlock()
		if created != nil {
			created.Shutdown()
		}
	})
	limits := Limits{MaxFlows: 3, MaxCacheEntries: 4, MaxSIPIPPairs: 5}
	first, err := InitDefaultWithConfig(limits)
	require.NoError(t, err)
	t.Setenv("LIPPYCAT_DETECTOR_MAX_FLOWS", "3")
	t.Setenv("LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", "4")
	t.Setenv("LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS", "5")
	checked, err := InitDefaultChecked()
	require.NoError(t, err)
	require.Same(t, first, checked)
	again, err := InitDefaultWithConfig(limits)
	require.NoError(t, err)
	require.Same(t, first, again)
	t.Setenv("LIPPYCAT_DETECTOR_MAX_FLOWS", "6")
	checked, err = InitDefaultChecked()
	require.Error(t, err)
	require.Nil(t, checked)
	limits.MaxFlows++
	refused, err := InitDefaultWithConfig(limits)
	require.Error(t, err)
	require.Nil(t, refused)
	require.Equal(t, 3, first.Limits().MaxFlows)
}

func TestSelectedDetectorNullCannotHideBehindDefault(t *testing.T) {
	for _, text := range []string{"detector: null\n", "detector:\n  max_flows: null\n"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(text), 0600))
		v := viper.New()
		v.SetDefault("detector.max_flows", 100000)
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
		_, err := ResolveLimits(v)
		require.Error(t, err)
	}
}
