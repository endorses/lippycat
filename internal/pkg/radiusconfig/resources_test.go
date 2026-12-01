package radiusconfig

import (
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestResolveResourcesUsesSharedRADIUSStartupValues(t *testing.T) {
	testResourceEnvironment(t)
	cmd, v := setup(t, `radius:
  ports: [1912, '1813', 1912, 1913]
  transaction_timeout: 'PRIVATE-invalid'
  quiet_guard: '40s'
  cleanup_interval: '750ms'
  max_candidates: '010'
  max_per_key: false
  max_suppression_keys: 7
  candidate_bytes: 1048576
  total_bytes: 2147483648
`, "--radius-transaction-timeout=20s")
	t.Setenv("LIPPYCAT_RADIUS_TRANSACTION_TIMEOUT", "PRIVATE-invalid")
	t.Setenv("LIPPYCAT_RADIUS_MAX_PER_KEY", "3")
	before := v.AllSettings()
	resources, err := ResolveResources(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, before, v.AllSettings())
	requested := ResourceValues{
		Ports:              []uint16{1912, 1813, 1912, 1913},
		TransactionTimeout: 20 * time.Second, QuietGuard: 40 * time.Second, CleanupInterval: 750 * time.Millisecond,
		MaxCandidates: 10, MaxPerKey: 3, MaxSuppressionKeys: 7,
		CandidateBytes: 1 << 20, TotalBytes: 2 << 30,
	}
	effective := requested
	effective.Ports = []uint16{1812, 1813, 1912, 1913}
	require.Equal(t, requested, resources.Requested)
	require.Equal(t, effective, resources.Effective)
	require.Equal(t, map[string]cmdutil.SettingSource{
		"radius.ports":                cmdutil.SourceViper,
		"radius.transaction_timeout":  cmdutil.SourceFlag,
		"radius.quiet_guard":          cmdutil.SourceViper,
		"radius.cleanup_interval":     cmdutil.SourceViper,
		"radius.max_candidates":       cmdutil.SourceViper,
		"radius.max_per_key":          cmdutil.SourceEnvironment,
		"radius.max_suppression_keys": cmdutil.SourceViper,
		"radius.candidate_bytes":      cmdutil.SourceViper,
		"radius.total_bytes":          cmdutil.SourceViper,
	}, resources.Sources)

	config, err := Resolve(cmd, v)
	require.NoError(t, err)
	require.Equal(t, requested, resourceValues(config.Ports, config.Correlation))
	require.NotNil(t, config.Correlation.Now)
	require.Contains(t, config.BPF(""), "udp port 1812 or udp port 1813 or udp port 1912 or udp port 1913")
	resources.Requested.Ports[0] = 9999
	require.Equal(t, effective, resources.Effective)
	resolvedAgain, err := ResolveResources(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, requested, resolvedAgain.Requested)
}

func TestResolveResourcesIgnoresSelectorsAndDoesNotBindFlags(t *testing.T) {
	testResourceEnvironment(t)
	cmd, v := setup(t, `radius:
  username: [PRIVATE-selector]
  mac: false
  attribute: [false, PRIVATE-attribute]
  operator_scope: null
  line_id: PRIVATE-line
li:
  radius:
    correlation_state_file: PRIVATE-file
`)
	before := v.AllSettings()
	resources, err := ResolveResources(v, nil)
	require.NoError(t, err)
	require.Equal(t, before, v.AllSettings())
	require.Equal(t, resources.Requested, resources.Effective)
	require.Equal(t, []uint16{1812, 1813}, resources.Effective.Ports)
	require.Equal(t, 30*time.Second, resources.Effective.QuietGuard)
	require.EqualValues(t, 96<<20, resources.Effective.TotalBytes)
	require.Len(t, resources.Sources, 9)
	for _, source := range resources.Sources {
		require.Equal(t, cmdutil.SourceDefault, source)
	}
	_, err = Resolve(cmd, v)
	require.ErrorContains(t, err, "radius.username")
	require.NotContains(t, err.Error(), "PRIVATE")
}

func TestResolveResourcesRejectsInvalidRADIUSBounds(t *testing.T) {
	testResourceEnvironment(t)
	for _, tc := range []struct {
		name, leaf, errorText string
	}{
		{"zero count", "  max_candidates: 0", "RADIUS transaction limits must be positive"},
		{"candidate cap", "  max_candidates: 1048577", "invalid RADIUS correlator limits"},
		{"per-key cap", "  max_per_key: 17", "invalid RADIUS correlator limits"},
		{"suppression cap", "  max_suppression_keys: 1048577", "invalid RADIUS correlator limits"},
		{"byte cap", "  total_bytes: 2147483649", "invalid RADIUS correlator limits"},
		{"byte relation", "  total_bytes: 67108864", "invalid RADIUS correlator limits"},
		{"byte type", "  candidate_bytes: PRIVATE-invalid", "radius.candidate_bytes"},
		{"lifetime minimum", "  transaction_timeout: 999ms", "invalid RADIUS correlator limits"},
		{"guard relation", "  quiet_guard: 29s", "invalid RADIUS correlator limits"},
		{"cleanup units", "  cleanup_interval: 1", "radius.cleanup_interval"},
		{"port limit", "  ports: [65536]", "radius.ports"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, v := setup(t, "radius:\n"+tc.leaf+"\n")
			_, err := ResolveResources(v, nil)
			require.ErrorContains(t, err, tc.errorText)
			require.NotContains(t, err.Error(), "PRIVATE")
			_, runtimeErr := Resolve(cmd, v)
			require.EqualError(t, runtimeErr, err.Error())
		})
	}
}

func TestResolveResourcesRetainsSelectedRADIUSNulls(t *testing.T) {
	testResourceEnvironment(t)
	for _, leaf := range []string{"ports", "transaction_timeout", "max_candidates", "candidate_bytes"} {
		t.Run(leaf, func(t *testing.T) {
			file := t.TempDir() + "/lippycat.yaml"
			require.NoError(t, os.WriteFile(file, []byte("radius:\n  "+leaf+": null\n"), 0600))
			v := viper.New()
			require.NoError(t, cmdutil.LoadConfigFile(v, file))
			_, err := ResolveResources(v, nil)
			require.ErrorContains(t, err, "radius."+leaf)
		})
	}
}

func testResourceEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{"port", "transaction-timeout", "quiet-guard", "cleanup-interval", "max-candidates", "max-per-key", "max-suppression-keys", "candidate-bytes", "total-bytes"} {
		_, _, key := radiusSettingNames(name)
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}
