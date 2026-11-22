//go:build hunter || all

package hunt

import (
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterPolicyFixture() map[string]any {
	return map[string]any{
		"mode": "shared", "domain": "capture", "authority": "authority",
		"trusted_cert": "/unopened/policy.pem", "state_file": "/unopened/policy.state",
	}
}

func TestHunterPolicyAllProfilesRejectBeforeDebugAndRuntime(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		for _, tc := range []struct {
			name, key, want string
			value           any
		}{
			{"null mode", "mode", "mode", nil},
			{"numeric domain", "domain", "domain", 123},
			{"boolean duration", "sync_interval", "sync_interval", false},
			{"negative duration", "sync_interval", "sync_interval", "-1ns"},
			{"authority signing", "signing_key", "cannot sign or replicate", "/SECRET/key.pem"},
			{"authority replicas", "replicas", "cannot sign or replicate", []any{map[string]any{"address": "replica.example:55555"}}},
			{"invalid private replica", "replicas", "cannot sign or replicate", []any{map[string]any{"address": "SECRET-user:SECRET-password@host:55555"}}},
			{"LI cached startup", "startup", "startup wait", "cached"},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				f := newHunterPreflightFixture(t, protocol)
				policy := hunterPolicyFixture()
				policy[tc.key] = tc.value
				if tc.name == "LI cached startup" {
					policy["owner"], policy["storage_protection"] = "li", "encrypted"
					policy["storage_keys"] = map[string]any{"active": map[string]any{"id": "active", "file": "/unopened/key"}}
				}
				setHunterPreflightLeaf(f.settings, "hunter.filter_policy", policy)
				setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
				f.load(t)
				f.command.SetArgs(nil)
				err := f.command.Execute()
				require.ErrorContains(t, err, tc.want)
				require.NotContains(t, err.Error(), "SECRET")
				require.NotContains(t, err.Error(), "pprof")
				require.Zero(t, f.runtimeEntered)
				f.assertNoStores(t)
				err = runHuntProtocol(f.command, nil, protocol, "", nil)
				require.ErrorContains(t, err, tc.want)
				f.assertNoStores(t)
			})
		}
	}
}

func TestHunterPolicyAllProfilesPreserveDefaultsAndSelectedObject(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			f := newHunterPreflightFixture(t, protocol)
			policy := hunterPolicyFixture()
			policy["sync_interval"] = "0s"
			setHunterPreflightLeaf(f.settings, "hunter.filter_policy", policy)
			f.load(t)
			f.command.SetArgs(nil)
			require.NoError(t, f.command.Execute())
			require.Equal(t, "shared", f.effective.FilterPolicy.Mode)
			require.Equal(t, "wait", f.effective.FilterPolicy.Startup)
			require.Equal(t, 5*time.Second, f.effective.FilterPolicy.SyncInterval)
			f.assertNoStores(t)
			// A replacement object must not borrow a null or shared leaf from
			// the lower-priority file.
			viper.Set("hunter.filter_policy", map[string]any{"mode": "processor"})
			require.NoError(t, f.command.Execute())
			require.Equal(t, "processor", f.effective.FilterPolicy.Mode)
			require.Empty(t, f.effective.FilterPolicy.Domain)
			f.assertNoStores(t)
		})
	}
}
