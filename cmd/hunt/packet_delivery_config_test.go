//go:build hunter || all

package hunt

import (
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterPacketDeliveryFieldsStrict(t *testing.T) {
	paths := [][]string{{"destination_id"}, {"trusted_cert"}, {"spool", "dir"}, {"spool", "protection"}, {"spool", "exhaustion_policy"}, {"spool", "keys", "active", "id"}, {"spool", "keys", "active", "file"}, {"spool", "keys", "legacyid"}}
	for _, path := range paths {
		for _, bad := range []any{nil, true, 42, 1.5, []string{"secret"}, map[string]any{"secret": "value"}, "secret\x00value"} {
			t.Run(strings.Join(path, ".")+"/"+typePacketInput(bad), func(t *testing.T) {
				root := map[string]any{}
				node := root
				for _, part := range path[:len(path)-1] {
					child := map[string]any{}
					node[part] = child
					node = child
				}
				node[path[len(path)-1]] = bad
				v := viper.New()
				v.Set("hunter.packets", root)
				_, err := resolveHunterPacketDeliveryFields(v)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "secret")
			})
		}
	}
	for _, path := range [][]string{{"spool"}, {"spool", "keys"}, {"spool", "keys", "active"}, {"spool", "keys", "prior"}} {
		for _, bad := range []any{nil, "secret", true, 4} {
			t.Run("object/"+strings.Join(path, ".")+"/"+typePacketInput(bad), func(t *testing.T) {
				root := map[string]any{}
				node := root
				for _, part := range path[:len(path)-1] {
					child := map[string]any{}
					node[part] = child
					node = child
				}
				node[path[len(path)-1]] = bad
				v := viper.New()
				v.Set("hunter.packets", root)
				_, err := resolveHunterPacketDeliveryFields(v)
				require.Error(t, err)
				require.NotContains(t, err.Error(), "secret")
			})
		}
	}
	for _, bad := range []any{[]any{nil}, []any{"secret"}, []any{map[string]any{"file": 42}}} {
		v := viper.New()
		v.Set("hunter.packets.spool.keys.prior", bad)
		_, err := resolveHunterPacketDeliveryFields(v)
		require.Error(t, err)
	}
}

func typePacketInput(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case int:
		return "int"
	case float64:
		return "float"
	case string:
		return "string"
	case []string:
		return "list"
	default:
		return "object"
	}
}

func TestHunterPacketDeliveryFieldsProjectionAndDetachment(t *testing.T) {
	input := packetforwarding.Config{DeliveryProfile: "ignored", AckScope: "ignored", DestinationID: "destination", TrustedCert: "/cert", Spool: packetforwarding.SpoolConfig{Directory: "/spool", Protection: "encrypted", ExhaustionPolicy: "stop", MaxBytes: 999, Keys: securestore.KeyConfig{Active: securestore.KeyRef{ID: "active", File: "/active"}, Prior: []securestore.KeyRef{{ID: "prior", File: "/prior"}}, LegacyID: "prior"}}}
	v := viper.New()
	v.Set("hunter.packets", &input)
	got, err := resolveHunterPacketDeliveryFields(v)
	require.NoError(t, err)
	want := input
	want.DeliveryProfile = ""
	want.AckScope = ""
	want.Spool.MaxBytes = 0
	require.Equal(t, want, got)
	input.Spool.Keys.Prior[0].ID = "mutated"
	require.Equal(t, "prior", got.Spool.Keys.Prior[0].ID)
	got.Spool.Keys.Prior[0].File = "changed"
	require.Equal(t, "/prior", input.Spool.Keys.Prior[0].File)
	// Already checked fields and unknown fields do not participate in decoding.
	v.Set("hunter.packets", map[string]any{"delivery_profile": map[string]any{"bad": true}, "ack_scope": false, "unknown": []int{1}, "spool": map[string]any{"max_bytes": false, "max_record_bytes": nil, "max_read_bytes": []int{1}, "max_age": true, "max_records": "bad", "max_loss_ranges": map[string]any{}, "keys": map[string]any{"ACTIVE": map[string]any{"ID": "a", "FILE": "/a"}, "PRIOR": []any{}, "LEGACYID": "a"}}})
	got, err = resolveHunterPacketDeliveryFields(v)
	require.NoError(t, err)
	require.Equal(t, "a", got.Spool.Keys.Active.ID)
	require.Equal(t, "a", got.Spool.Keys.LegacyID)
}

func TestHunterPacketDeliveryFieldsSelectedParent(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  packets:\n    destination_id: lower\n    trusted_cert: /lower\n    spool:\n      keys:\n        active:\n          id: lower\n          file: /lower\n")))
	v.Set("hunter.packets", map[string]any{"destination_id": "replacement"})
	got, err := resolveHunterPacketDeliveryFields(v)
	require.NoError(t, err)
	require.Equal(t, packetforwarding.Config{DestinationID: "replacement"}, got)
	for _, yaml := range []string{"hunter:\n  packets: null\n", "hunter: null\n", "hunter: false\n", "hunter:\n  packets: []\n", "hunter:\n  packets:\n    spool:\n      keys:\n        prior: null\n"} {
		t.Run(yaml, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(yaml)))
			_, err := resolveHunterPacketDeliveryFields(v)
			require.Error(t, err)
		})
	}
	got, err = resolveHunterPacketDeliveryFields(viper.New())
	require.NoError(t, err)
	require.Zero(t, got)
	got, err = resolveHunterPacketDeliveryFields(nil)
	require.NoError(t, err)
	require.Zero(t, got)
}

func TestHunterPacketDeliveryFieldsPriorBoundBeforeDecode(t *testing.T) {
	for _, count := range []int{securestore.MaxPriorKeys, securestore.MaxPriorKeys + 1} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			prior := make([]securestore.KeyRef, count)
			for i := range prior {
				prior[i] = securestore.KeyRef{ID: "prior", File: "/not-opened/key"}
			}
			v := viper.New()
			v.Set("hunter.packets.spool.keys.prior", prior)
			got, err := resolveHunterPacketDeliveryFields(v)
			if count == securestore.MaxPriorKeys {
				require.NoError(t, err)
				require.Equal(t, prior, got.Spool.Keys.Prior)
				return
			}
			require.ErrorContains(t, err, "hunter.packets.spool.keys.prior supports at most four")
			require.NotContains(t, err.Error(), "/not-opened")
			// A malformed first element cannot outrank the collection bound:
			// no element decoding or reference cloning starts for an oversized list.
			v.Set("hunter.packets.spool.keys.prior", make([]any, count))
			_, err = resolveHunterPacketDeliveryFields(v)
			require.ErrorContains(t, err, "supports at most four")
		})
	}
}
