//go:build processor || tap || all

package processor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestProcessorDetectorRefusalPrecedesManagedStore(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for key, value := range map[string]any{"max_flows": 0, "max_cache_entries": "SECRET-invalid", "max_sip_ip_pairs": false} {
		t.Run(key, func(t *testing.T) {
			viper.Reset()
			viper.Set("detector."+key, value)
			root := filepath.Join(t.TempDir(), "managed")
			p, err := New(Config{FilterFile: filepath.Join(root, "filters.yaml"), TLSEnabled: true, TLSCAFile: "/missing/SECRET-ca"})
			require.Nil(t, p)
			require.ErrorContains(t, err, "detector."+key)
			require.NotContains(t, err.Error(), "SECRET")
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}

func TestProcessorDetectorExplicitLimitsAndDisabledMismatch(t *testing.T) {
	const marker = "LIPPYCAT_TEST_PROCESSOR_DETECTOR_OWNER"
	if os.Getenv(marker) != "child" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProcessorDetectorExplicitLimitsAndDisabledMismatch$")
		command.Env = append(os.Environ(), marker+"=child")
		output, err := command.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	viper.Reset()
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, env := range []string{"LIPPYCAT_DETECTOR_MAX_FLOWS", "LIPPYCAT_DETECTOR_MAX_CACHE_ENTRIES", "LIPPYCAT_DETECTOR_MAX_SIP_IP_PAIRS"} {
		require.NoError(t, os.Unsetenv(env))
	}
	limits := detector.Limits{MaxFlows: 11, MaxCacheEntries: 13, MaxSIPIPPairs: 17}
	viper.Set("detector.max_flows", limits.MaxFlows)
	viper.Set("detector.max_cache_entries", limits.MaxCacheEntries)
	viper.Set("detector.max_sip_ip_pairs", limits.MaxSIPIPPairs)
	p, err := newTestProcessor(t, Config{ProcessorID: "owner", ListenAddr: "127.0.0.1:0", EnableDetection: true})
	require.NoError(t, err)
	require.Equal(t, limits, p.detector.Limits())
	viper.Set("detector.max_flows", limits.MaxFlows+1)
	root := filepath.Join(t.TempDir(), "managed")
	next, err := newTestProcessor(t, Config{ProcessorID: "disabled", ListenAddr: "127.0.0.1:0", EnableDetection: false, FilterFile: filepath.Join(root, "filters.yaml")})
	require.NoError(t, err, "processor-owned detector limits no longer depend on a global instance")
	require.NotNil(t, next)
	require.Nil(t, next.detector)
	require.Nil(t, detector.GetDefaultIfInitialized(), "processor creation never initializes the process-global detector")
}
