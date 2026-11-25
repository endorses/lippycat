package cmdutil

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func strictAdmissionFixture(t *testing.T, prefix, body string) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	cmd := &cobra.Command{Use: "voip"}
	RegisterMediaAdmissionFlags(cmd, v, prefix)
	path := filepath.Join(t.TempDir(), "selected.yaml")
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	for i := range lines {
		lines[i] = strings.TrimPrefix(lines[i], "  ")
	}
	require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML(prefix, strings.Join(lines, "\n"))), 0600))
	require.NoError(t, LoadConfigFile(v, path))
	return v, cmd
}

func TestMediaAdmissionStrictRejectsCoercionAndNarrowing(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		for _, body := range []string{
			"  enabled: '1'\n", "  enabled: 1\n", "  enabled: null\n",
			"  endpoint_capacity: 40.5\n", "  endpoint_capacity: true\n",
			"  pending_bytes: '0x100'\n", "  replay_guard_bytes: '+1024'\n",
			"  shadow_sample_every: 4294967297\n", "  shadow_sample_every: -1\n",
			"  pending_ttl: true\n", "  pending_ttl: 1.5\n", "  pending_ttl: null\n",
		} {
			t.Run(prefix+"/"+body, func(t *testing.T) {
				v, _ := strictAdmissionFixture(t, prefix, body)
				_, err := ReadMediaAdmissionConfig(v, prefix)
				require.Error(t, err)
			})
		}
	}
}

func TestMediaAdmissionStrictEveryLeafAndDefaults(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		v := viper.New()
		cmd := &cobra.Command{Use: "voip"}
		RegisterMediaAdmissionFlags(cmd, v, prefix)
		got, err := ReadMediaAdmissionConfig(v, prefix)
		require.NoError(t, err)
		require.Equal(t, mediaadmission.DefaultConfig(), got)
		for _, leaf := range []string{"enabled", "mode", "failure_policy", "endpoint_capacity", "owner_capacity", "max_endpoints_per_owner", "pending_dialog_capacity", "pending_endpoint_capacity", "pending_bytes", "pending_ttl", "replay_window", "replay_guard_capacity", "replay_guard_bytes", "expiration_batch", "retry_interval", "shadow_evidence_capacity", "shadow_sample_every", "missing_media_interval"} {
			for _, bad := range []any{nil, []any{}, map[string]any{}} {
				t.Run(fmt.Sprintf("%s/%s/%T", prefix, leaf, bad), func(t *testing.T) {
					v, _ := strictAdmissionFixture(t, prefix, "  "+leaf+": null\n")
					if bad != nil {
						v.Set(prefix+"."+leaf, bad)
					}
					_, err := ReadMediaAdmissionConfig(v, prefix)
					require.ErrorContains(t, err, prefix+"."+leaf)
				})
			}
		}
	}
}

func TestMediaAdmissionStrictWidthsDurationsAndOwnedDomains(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		v, _ := strictAdmissionFixture(t, prefix, "  enabled: 'FaLsE'\n  mode: shadow\n  failure_policy: closed\n  endpoint_capacity: '00064'\n  shadow_sample_every: 4294967295\n  pending_ttl: 1000000000\n  replay_window: 3s\n  retry_interval: 1ns\n  missing_media_interval: 2s\n  interface_domains:\n    zero: 0\n    max: 4294967295\n")
		got, err := ReadMediaAdmissionConfig(v, prefix)
		require.NoError(t, err)
		require.False(t, got.Enabled)
		require.Equal(t, mediaadmission.ModeShadow, got.Mode)
		require.Equal(t, mediaadmission.FailureClosed, got.FailurePolicy)
		require.Equal(t, 64, got.EndpointCapacity)
		require.Equal(t, uint32(math.MaxUint32), got.ShadowSampleEvery)
		require.Equal(t, time.Second, got.PendingTTL)
		require.Equal(t, time.Nanosecond, got.RetryInterval)
		require.EqualValues(t, math.MaxUint32, got.InterfaceDomains["max"])
		v.Set(prefix+".interface_domains", map[string]mediaadmission.DomainID{"max": 1})
		require.EqualValues(t, math.MaxUint32, got.InterfaceDomains["max"])
		for _, bad := range []any{"0.1ns", "-1ns", uint64(math.MaxInt64) + 1, true, float64(1)} {
			v.Set(prefix+".pending_ttl", bad)
			_, err := ReadMediaAdmissionConfig(v, prefix)
			require.ErrorContains(t, err, prefix+".pending_ttl")
		}
	}
}

func TestMediaAdmissionStrictParentAndHigherPriorityOverrides(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		for _, raw := range []string{"null", "false", "17", "[]", "[one]", "SECRET-invalid"} {
			t.Run(prefix+"/"+raw, func(t *testing.T) {
				v := viper.New()
				cmd := &cobra.Command{Use: "voip"}
				RegisterMediaAdmissionFlags(cmd, v, prefix)
				parent, leaf, _ := strings.Cut(prefix, ".rtp_ebpf")
				require.Empty(t, leaf)
				path := filepath.Join(t.TempDir(), "selected.yaml")
				require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML(parent, "rtp_ebpf: "+raw)), 0600))
				require.NoError(t, LoadConfigFile(v, path))
				_, err := ReadMediaAdmissionConfig(v, prefix, cmd.Flags())
				require.ErrorContains(t, err, prefix)
				require.NotContains(t, err.Error(), "SECRET")
				v.Set(prefix, map[string]any{"enabled": false})
				got, err := ReadMediaAdmissionConfig(v, prefix, cmd.Flags())
				require.NoError(t, err)
				require.Equal(t, mediaadmission.DefaultConfig(), got)
			})
		}
		v, cmd := strictAdmissionFixture(t, prefix, "  enabled: null\n  shadow_sample_every: null\n  endpoint_capacity: null\n")
		require.NoError(t, cmd.Flags().Set("rtp-ebpf", "false"))
		require.NoError(t, cmd.Flags().Set("rtp-ebpf-shadow-sample-every", "0008"))
		v.Set(prefix+".endpoint_capacity", 128)
		got, err := ReadMediaAdmissionConfig(v, prefix, cmd.Flags())
		require.NoError(t, err)
		require.False(t, got.Enabled)
		require.EqualValues(t, 8, got.ShadowSampleEvery)
		require.Equal(t, 128, got.EndpointCapacity)
		// Missing leaves in a programmatic replacement must not inherit stale
		// selected-file null provenance. The established leaf lookup still owns
		// configured non-null values and bound flag precedence.
		v.Set(prefix, map[string]any{"enabled": false})
		got, err = ReadMediaAdmissionConfig(v, prefix, cmd.Flags())
		require.NoError(t, err)
		require.False(t, got.Enabled)
		v.Set(prefix+".mode", mediaadmission.ModeShadow)
		got, err = ReadMediaAdmissionConfig(v, prefix, cmd.Flags())
		require.NoError(t, err)
		require.Equal(t, mediaadmission.ModeShadow, got.Mode)
		v.Set(prefix+".unknown_field", []any{"still ignored"})
		_, err = ReadMediaAdmissionConfig(v, prefix, cmd.Flags())
		require.NoError(t, err)
		for _, text := range []string{"1", "t", "TRUE ", ""} {
			require.Error(t, cmd.Flags().Set("rtp-ebpf", text))
		}
		for _, text := range []string{"+1", "-1", "0x10", "4294967296", "SECRET"} {
			require.Error(t, cmd.Flags().Set("rtp-ebpf-shadow-sample-every", text))
		}
	}
}

func TestMediaAdmissionStrictCommandFlagErrorsDoNotEchoValues(t *testing.T) {
	for _, flag := range []string{"rtp-ebpf", "rtp-ebpf-shadow-sample-every"} {
		cmd := &cobra.Command{Use: "voip", SilenceErrors: true, SilenceUsage: true, RunE: func(*cobra.Command, []string) error { return nil }}
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		RegisterMediaAdmissionFlags(cmd, viper.New(), "hunter.voip.rtp_ebpf")
		cmd.SetArgs([]string{"--" + flag + "=SECRET-invalid-value"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "hunter.voip.rtp_ebpf")
		require.NotContains(t, err.Error(), "SECRET")
	}
}
