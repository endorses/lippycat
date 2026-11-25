//go:build tap || all

package tap

import (
	"context"
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func admissionTapFixture(t *testing.T, raw map[string]any) *cobra.Command {
	t.Helper()
	previous, previousFlags := *viper.GetViper(), filterStoreFlags
	previousContext := voipTapCmd.Context()
	t.Cleanup(func() {
		*viper.GetViper(), filterStoreFlags = previous, previousFlags
		voipTapCmd.SetContext(previousContext)
	})
	viper.Reset()
	voipTapCmd.SetContext(context.Background())
	viper.Set("tap.insecure", true)
	viper.Set("tap.interfaces", []string{"lo"})
	viper.Set("tap.debug_listen", "SECRET-invalid-debug-address")
	viper.Set("tap.voip.rtp_ebpf", raw)
	return voipTapCmd
}

func TestTapMediaAdmissionRefusesBeforeDebugAndActivation(t *testing.T) {
	for _, tc := range []struct {
		leaf string
		raw  any
	}{
		{"enabled", "1"}, {"mode", "SECRET-invalid"}, {"failure_policy", true},
		{"endpoint_capacity", 40000.5}, {"owner_capacity", true}, {"max_endpoints_per_owner", "+32"},
		{"pending_dialog_capacity", nil}, {"pending_endpoint_capacity", []any{}}, {"pending_bytes", -1},
		{"pending_ttl", "0.1ns"}, {"replay_window", false}, {"replay_guard_capacity", map[string]any{}},
		{"replay_guard_bytes", uint64(math.MaxUint64)}, {"expiration_batch", "0x100"},
		{"retry_interval", uint64(math.MaxInt64) + 1}, {"shadow_evidence_capacity", 1.5},
		{"shadow_sample_every", uint64(math.MaxUint32) + 1}, {"missing_media_interval", 0},
	} {
		t.Run(tc.leaf, func(t *testing.T) {
			cmd := admissionTapFixture(t, map[string]any{tc.leaf: tc.raw})
			err := TapCmd.PersistentPreRunE(cmd, nil)
			require.ErrorContains(t, err, "tap.voip.rtp_ebpf."+tc.leaf)
			require.NotContains(t, err.Error(), "SECRET")
			_, err = tapMediaAdmissionConfig(cmd)
			require.Error(t, err)
		})
	}
}

func TestTapMediaAdmissionPreparedCandidateIsOwnedAndConsumedOnce(t *testing.T) {
	cmd := admissionTapFixture(t, map[string]any{"enabled": false, "mode": "shadow", "interface_domains": map[string]any{"capture": math.MaxUint32}})
	viper.Set("tap.debug_listen", "")
	require.NoError(t, TapCmd.PersistentPreRunE(cmd, nil))
	viper.Set("tap.voip.rtp_ebpf", map[string]any{"enabled": true, "pending_bytes": 0, "interface_domains": map[string]any{"capture": 1}})
	prepared, err := tapMediaAdmissionConfig(cmd)
	require.NoError(t, err)
	require.False(t, prepared.Enabled)
	require.Equal(t, mediaadmission.ModeShadow, prepared.Mode)
	require.EqualValues(t, math.MaxUint32, prepared.InterfaceDomains["capture"])
	_, err = tapMediaAdmissionConfig(cmd)
	require.ErrorContains(t, err, "pending_bytes")
}

func TestTapMediaAdmissionFailedDebugClearsPreparedCandidate(t *testing.T) {
	cmd := admissionTapFixture(t, map[string]any{"enabled": false})
	require.Error(t, TapCmd.PersistentPreRunE(cmd, nil))
	viper.Set("tap.voip.rtp_ebpf.pending_bytes", 0)
	_, err := tapMediaAdmissionConfig(cmd)
	require.ErrorContains(t, err, "pending_bytes")
}

func TestTapMediaAdmissionDirectEntryUsesSameStrictFlags(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	cmd := &cobra.Command{Use: "voip"}
	cmdutil.RegisterMediaAdmissionFlags(cmd, viper.GetViper(), "tap.voip.rtp_ebpf")
	viper.Set("tap.voip.rtp_ebpf.enabled", []any{"invalid"})
	require.NoError(t, cmd.Flags().Set("rtp-ebpf", "false"))
	config, err := tapMediaAdmissionConfig(cmd)
	require.NoError(t, err)
	require.False(t, config.Enabled)
}
