//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterDetectorRefusalPrecedesPersistentState(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	before := detector.GetDefaultIfInitialized()
	for key, value := range map[string]any{"max_flows": 0, "max_cache_entries": "SECRET-invalid", "max_sip_ip_pairs": false} {
		t.Run(key, func(t *testing.T) {
			viper.Reset()
			viper.Set("detector."+key, value)
			root := filepath.Join(t.TempDir(), "persistent")
			h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", TLSEnabled: true, TLSCAFile: "/missing/SECRET-ca", FilterPolicy: filterpolicy.Config{Mode: "shared", StateFile: filepath.Join(root, "policy")}, EventSpoolDir: filepath.Join(root, "events")})
			require.Nil(t, h)
			require.ErrorContains(t, err, "detector."+key)
			require.NotContains(t, err.Error(), "SECRET")
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			require.Same(t, before, detector.GetDefaultIfInitialized())
		})
	}
}

func TestHunterDetectorSnapshotAndMismatch(t *testing.T) {
	const marker = "LIPPYCAT_TEST_HUNTER_DETECTOR_OWNER"
	if os.Getenv(marker) != "child" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestHunterDetectorSnapshotAndMismatch$")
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
	require.Nil(t, detector.GetDefaultIfInitialized())
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555"})
	require.NoError(t, err)
	defer h.closeRADIUSCapture()
	defer func() { require.NoError(t, h.filterManager.CloseSharedPolicy()) }()
	require.Equal(t, limits, h.detectorLimits)
	require.Nil(t, detector.GetDefaultIfInitialized(), "constructor saves limits without lazy detector activation")
	viper.Set("detector.max_flows", 0)
	af, err := NewApplicationFilterWithLimits(nil, h.detectorLimits)
	require.NoError(t, err)
	defer af.Close()
	defer af.detector.Shutdown()
	require.Equal(t, limits, af.detector.Limits(), "application filter must use the owner's original immutable limits")
	viper.Set("detector.max_flows", limits.MaxFlows+1)
	root := filepath.Join(t.TempDir(), "persistent")
	next, err := New(Config{HunterID: "next", ProcessorAddr: "processor:55555", EventSpoolDir: root})
	require.Nil(t, next)
	require.ErrorContains(t, err, "differ")
	_, err = os.Stat(root)
	require.ErrorIs(t, err, os.ErrNotExist)
}
