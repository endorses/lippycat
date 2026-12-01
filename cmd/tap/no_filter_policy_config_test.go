//go:build tap || all

package tap

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func clearTapNoFilterPolicyEnvironment(t *testing.T) {
	t.Helper()
	name := tapNoFilterPolicySetting.Environment
	t.Setenv(name, "")
	require.NoError(t, os.Unsetenv(name))
}

func testTapNoFilterPolicyCapture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "empty.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	return path
}

func TestTapNoFilterPolicyPreflightPrecedenceReachesApplicationFilter(t *testing.T) {
	for _, tc := range []struct {
		name, yaml, env, flag string
		want                  hunter.NoFilterPolicy
	}{
		{name: "default deny", want: hunter.NoFilterPolicyDeny},
		{name: "selected YAML allow", yaml: "  no_filter_policy: allow\n", want: hunter.NoFilterPolicyAllow},
		{name: "canonical environment allow overrides YAML", yaml: "  no_filter_policy: deny\n", env: "allow", want: hunter.NoFilterPolicyAllow},
		{name: "explicit CLI deny overrides environment", env: "allow", flag: "deny", want: hunter.NoFilterPolicyDeny},
		{name: "explicit CLI allow overrides malformed environment", env: "PRIVATE-value", flag: "allow", want: hunter.NoFilterPolicyAllow},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearTapNoFilterPolicyEnvironment(t)
			t.Setenv("LIPPYCAT_HUNTER_NO_FILTER_POLICY", "allow")
			path := testTapNoFilterPolicyCapture(t)
			input := fmt.Sprintf("tap:\n  insecure: true\n  offline:\n    files: [%q]\n%s", path, tc.yaml)
			tapAutoRotatePreflightFixture(t, TapCmd, input)
			if tc.env != "" {
				t.Setenv(tapNoFilterPolicySetting.Environment, tc.env)
			}
			flags := TapCmd.PersistentFlags()
			flag := flags.Lookup(tapNoFilterPolicySetting.Flag)
			previous, changed := flag.Value.String(), flag.Changed
			t.Cleanup(func() {
				require.NoError(t, flag.Value.Set(previous))
				flag.Changed = changed
			})
			if tc.flag != "" {
				require.NoError(t, flags.Set(tapNoFilterPolicySetting.Flag, tc.flag))
			}
			require.NoError(t, TapCmd.PersistentPreRunE(TapCmd, nil))

			// The application filter must use the exact checked policy from preflight.
			t.Setenv(tapNoFilterPolicySetting.Environment, "PRIVATE-value-after-preflight")
			prepared := tapPreparedNoFilterPolicy(TapCmd)
			require.Equal(t, tc.want, prepared)
			filter, err := createApplicationFilterWithObservationClock(GPUConfig{}, nil, prepared)
			require.NoError(t, err)
			t.Cleanup(filter.Close)
			packet := tapAdmissionPacket(t, "fixture", []byte("synthetic payload"), false).Packet
			require.Equal(t, tc.want, filter.GetNoFilterPolicy())
			require.False(t, filter.MatchPacket(packet), "an absent managed policy cannot select packets")
			require.NoError(t, filter.UpdateFiltersChecked(nil))
			require.Equal(t, tc.want == hunter.NoFilterPolicyAllow, filter.MatchPacket(packet))
			require.NoError(t, filter.UpdateFiltersChecked([]*management.Filter{{
				Id: "active-sip-selector", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true,
			}}))
			require.False(t, filter.MatchPacket(packet), "allow cannot bypass an active selector")
		})
	}
}

func TestTapNoFilterPolicyRejectsMalformedBeforeDebugAndStores(t *testing.T) {
	for _, cmd := range []*cobra.Command{TapCmd, voipTapCmd, dnsTapCmd, httpTapCmd, tlsTapCmd, emailTapCmd, radiusTapCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			tapAutoRotatePreflightFixture(t, cmd, "tap: {insecure: true, debug_listen: '0.0.0.0:0'}")
			t.Setenv(tapNoFilterPolicySetting.Environment, "PRIVATE-value")
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.EqualError(t, err, "tap.no_filter_policy must be allow or deny")
		})
	}
	configDir := filepath.Join(t.TempDir(), "managed")
	tapAutoRotatePreflightFixture(t, TapCmd, "tap: {no_filter_policy: PRIVATE-value}")
	clearTapNoFilterPolicyEnvironment(t)
	runtime, err := newTapRuntime(processor.Config{FilterFile: filepath.Join(configDir, "filters.yaml")}, "",
		protocolcatalog.MustLookup("generic"), tapRuntimeHooks{})
	require.Nil(t, runtime)
	require.EqualError(t, err, "tap.no_filter_policy must be allow or deny")
	_, err = os.Stat(configDir)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestTapNoFilterPolicyRejectsNonStringAndEmptySettings(t *testing.T) {
	clearTapNoFilterPolicyEnvironment(t)
	for _, yaml := range []string{"true", "1", "' '", "''", "null", "[]", "{}"} {
		t.Run(yaml, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("tap: {no_filter_policy: "+yaml+"}")))
			_, err := resolveTapNoFilterPolicy(v, nil)
			require.EqualError(t, err, "tap.no_filter_policy must be allow or deny")
		})
	}
}

func TestTapNoFilterPolicyAllowRetainsOfflineRestrictions(t *testing.T) {
	for _, tc := range []struct{ extra, want string }{
		{"  processor_addr: '127.0.0.1:12345'\n", "replay provenance"},
		{"  voip:\n    rtp_ebpf:\n      enabled: true\n", "RTP eBPF"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			clearTapNoFilterPolicyEnvironment(t)
			path := testTapNoFilterPolicyCapture(t)
			input := fmt.Sprintf("tap:\n  insecure: true\n  no_filter_policy: allow\n  offline:\n    files: [%q]\n%s", path, tc.extra)
			tapAutoRotatePreflightFixture(t, TapCmd, input)
			require.ErrorContains(t, TapCmd.PersistentPreRunE(TapCmd, nil), tc.want)
		})
	}
}
