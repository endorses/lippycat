//go:build hunter || all

package hunt

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterMediaAdmissionRefusesBeforeDebugAndActivation(t *testing.T) {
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
			f := newHunterPreflightFixture(t, "voip")
			cmdutil.RegisterMediaAdmissionFlags(f.command, viper.GetViper(), "hunter.voip.rtp_ebpf")
			setHunterPreflightLeaf(f.settings, "hunter.voip.rtp_ebpf."+tc.leaf, tc.raw)
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.ErrorContains(t, err, "hunter.voip.rtp_ebpf."+tc.leaf)
			require.NotContains(t, err.Error(), "SECRET")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
			_, err = hunterMediaAdmissionConfig(f.command)
			require.Error(t, err, "failed preflight must not leave a stale candidate")
		})
	}
	for _, tc := range []struct {
		leaf string
		raw  any
	}{
		{"endpoint_capacity", 1<<30 + 1}, {"shadow_evidence_capacity", 1<<22 + 1},
		{"interface_domains", map[string]any{"capture": 4096}},
	} {
		t.Run("enabled representation/"+tc.leaf, func(t *testing.T) {
			f := newHunterPreflightFixture(t, "voip")
			setHunterPreflightLeaf(f.settings, "hunter.voip.rtp_ebpf.enabled", true)
			setHunterPreflightLeaf(f.settings, "hunter.voip.rtp_ebpf."+tc.leaf, tc.raw)
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterMediaAdmissionPreparedCandidateIsOwnedAndConsumedOnce(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	setHunterPreflightLeaf(f.settings, "hunter.voip.rtp_ebpf", map[string]any{"enabled": false, "mode": "shadow", "shadow_sample_every": uint32(math.MaxUint32), "interface_domains": map[string]any{"capture": math.MaxUint32}})
	f.load(t)
	f.command.SetArgs(nil)
	require.NoError(t, f.command.Execute())
	viper.Set("hunter.voip.rtp_ebpf", map[string]any{"enabled": true, "endpoint_capacity": 0, "interface_domains": map[string]any{"capture": 1}})
	prepared, err := hunterMediaAdmissionConfig(f.command)
	require.NoError(t, err, "runtime must consume the exact pre-debug candidate")
	require.False(t, prepared.Enabled)
	require.Equal(t, mediaadmission.ModeShadow, prepared.Mode)
	require.EqualValues(t, math.MaxUint32, prepared.ShadowSampleEvery)
	require.EqualValues(t, math.MaxUint32, prepared.InterfaceDomains["capture"])
	prepared.InterfaceDomains["capture"] = 7
	_, err = hunterMediaAdmissionConfig(f.command)
	require.ErrorContains(t, err, "endpoint_capacity", "direct/reused runtime entries revalidate after consuming the candidate")
	f.assertNoStores(t)
}

func TestHunterMediaAdmissionFailedDebugClearsPreparedCandidate(t *testing.T) {
	f := newHunterPreflightFixture(t, "voip")
	setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "invalid-debug-address")
	f.load(t)
	f.command.SetArgs(nil)
	require.Error(t, f.command.Execute())
	viper.Set("hunter.voip.rtp_ebpf.pending_bytes", 0)
	_, err := hunterMediaAdmissionConfig(f.command)
	require.ErrorContains(t, err, "pending_bytes")
	f.assertNoStores(t)
}
