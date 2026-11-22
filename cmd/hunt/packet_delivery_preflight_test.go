//go:build hunter || all

package hunt

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func packetDeliveryPreflightValues() map[string]any {
	return map[string]any{
		"delivery_profile": "reliable", "destination_id": "receiver", "trusted_cert": "/unopened/receipt.pem",
		"spool": map[string]any{"dir": "/unopened/packets", "protection": "encrypted", "keys": map[string]any{"active": map[string]any{"id": "active", "file": "/unopened/key"}}},
	}
}

func TestHunterPacketDeliveryAllProfilesRejectTypesBeforeDebug(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		for _, key := range []string{"destination_id", "trusted_cert", "spool.dir", "spool.protection", "spool.exhaustion_policy", "spool.keys", "spool.keys.active", "spool.keys.active.id", "spool.keys.active.file", "spool.keys.prior", "spool.keys.legacyid"} {
			for _, raw := range []any{nil, false, 1.5} {
				t.Run(protocol+"/"+key+"/"+fmt.Sprintf("%T", raw), func(t *testing.T) {
					f := newHunterPreflightFixture(t, protocol)
					setHunterPreflightLeaf(f.settings, "hunter.packets", packetDeliveryPreflightValues())
					setHunterPreflightLeaf(f.settings, "hunter.packets."+key, raw)
					setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
					f.load(t)
					f.command.SetArgs(nil)
					err := f.command.Execute()
					require.ErrorContains(t, err, "hunter.packets."+key)
					require.NotContains(t, err.Error(), "SECRET")
					require.Zero(t, f.runtimeEntered)
					f.assertNoStores(t)
				})
			}
		}
	}
}

func TestHunterPacketDeliveryAllProfilesRejectIneffectiveAndInvalidStorage(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		for _, tc := range []struct {
			name, key, want string
			value           any
		}{
			{"best effort keys", "delivery_profile", "require reliable", "best_effort"},
			{"bad protection", "spool.protection", "protection", "SECRET-invalid"},
			{"private keys", "spool.protection", "forbids encryption", "private"},
			{"invalid active ID", "spool.keys.active.id", "key ID", "SECRET-invalid/id"},
			{"invalid prior", "spool.keys.prior", "key ID", []any{map[string]any{"id": "SECRET-invalid/id", "file": "/unopened/prior"}}},
			{"unconfigured legacy", "spool.keys.legacyid", "legacy key ID", "SECRET-unconfigured"},
		} {
			t.Run(protocol+"/"+tc.name, func(t *testing.T) {
				f := newHunterPreflightFixture(t, protocol)
				setHunterPreflightLeaf(f.settings, "hunter.packets", packetDeliveryPreflightValues())
				setHunterPreflightLeaf(f.settings, "hunter.packets."+tc.key, tc.value)
				setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
				f.load(t)
				f.command.SetArgs(nil)
				err := f.command.Execute()
				require.ErrorContains(t, err, tc.want)
				require.NotContains(t, err.Error(), "SECRET")
				require.NotContains(t, err.Error(), "read encryption key")
				require.Zero(t, f.runtimeEntered)
				f.assertNoStores(t)
			})
		}
	}
}
