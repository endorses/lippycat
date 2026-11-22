package filterpolicy_test

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterPolicyValues() map[string]any {
	return map[string]any{"mode": "shared", "domain": "capture", "authority": "authority", "trusted_cert": "/not-opened/trust", "state_file": "/not-created/state"}
}

func readHunterPolicy(value any) (filterpolicy.Config, error) {
	v := viper.New()
	v.Set("hunter.filter_policy", value)
	return filterpolicy.HunterFromViper(v, "hunter")
}

func TestHunterFromViperChecksEveryPolicyFieldWithoutCoercion(t *testing.T) {
	configType := reflect.TypeFor[filterpolicy.Config]()
	seen := make(map[string]bool)
	for index := 0; index < configType.NumField(); index++ {
		field := configType.Field(index).Tag.Get("mapstructure")
		seen[field] = true
		for _, value := range []any{nil, true, 1.25} {
			t.Run(fmt.Sprintf("%s/%T", field, value), func(t *testing.T) {
				values := hunterPolicyValues()
				values[field] = value
				_, err := readHunterPolicy(values)
				require.ErrorContains(t, err, "hunter.filter_policy."+field)
			})
		}
	}
	require.Len(t, seen, 12, "new policy fields must also enter the strict decoding matrix")
	for _, field := range []string{"owner", "mode", "domain", "authority", "trusted_cert", "signing_key", "state_file", "startup", "storage_protection"} {
		values := hunterPolicyValues()
		values[field] = 123
		_, err := readHunterPolicy(values)
		require.ErrorContains(t, err, field+" must be a string")
	}
}

func TestHunterFromViperDurationCompatibilityAndBounds(t *testing.T) {
	for _, value := range []any{0, int64(1), time.Second, uint64(math.MaxInt64), "0", "0ns", "1.5s", "2562047h47m16.854775807s"} {
		t.Run(fmt.Sprint(value), func(t *testing.T) {
			values := hunterPolicyValues()
			values["sync_interval"] = value
			got, err := readHunterPolicy(values)
			require.NoError(t, err)
			legacy := viper.New()
			legacy.Set("hunter.filter_policy", values)
			want, err := filterpolicy.FromViper(legacy, "hunter")
			require.NoError(t, err)
			require.Equal(t, want.SyncInterval, got.SyncInterval)
		})
	}
	for _, value := range []any{uint64(math.MaxInt64) + 1, uint64(math.MaxUint64), 0.0, false, "0.1ns", "-0.1ns", "2562047h47m16.854775808s", "1000", "invalid", -1, "-1s"} {
		values := hunterPolicyValues()
		values["sync_interval"] = value
		_, err := readHunterPolicy(values)
		require.Error(t, err, "invalid duration %v", value)
	}
}

func TestHunterFromViperEffectiveParentAndNullShapes(t *testing.T) {
	for _, content := range []string{
		"hunter: null", "hunter: false", "hunter: []", "hunter:\n  filter_policy: null", "hunter:\n  filter_policy: false", "hunter:\n  filter_policy: []", "hunter.filter_policy: null",
	} {
		t.Run(content, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(content)))
			_, err := filterpolicy.HunterFromViper(v, "hunter")
			require.Error(t, err)
			v.Set("hunter.filter_policy", map[string]any{})
			got, err := filterpolicy.HunterFromViper(v, "hunter")
			require.NoError(t, err)
			require.Equal(t, "processor", got.Mode)
		})
	}
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  filter_policy:\n    mode: shared\n    domain: null\n    signing_key: bad\n")))
	v.Set("hunter.filter_policy", hunterPolicyValues())
	got, err := filterpolicy.HunterFromViper(v, "hunter")
	require.NoError(t, err, "whole-parent replacement must omit lower null and signing key")
	require.Equal(t, "capture", got.Domain)
	v.Set("hunter.filter_policy.domain", false)
	_, err = filterpolicy.HunterFromViper(v, "hunter")
	require.ErrorContains(t, err, "domain must be a string")
	for _, lower := range []string{"null", "{}"} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  filter_policy: "+lower)))
		v.Set("hunter", map[string]any{"id": "replacement"})
		got, err := filterpolicy.HunterFromViper(v, "hunter")
		require.NoError(t, err, "ancestor override retains the legacy exact-key lookup behavior")
		want, err := filterpolicy.FromViper(v, "hunter")
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, empty := range []*viper.Viper{nil, viper.New()} {
		got, err := filterpolicy.HunterFromViper(empty, "hunter")
		require.NoError(t, err)
		require.Equal(t, filterpolicy.Config{Mode: "processor"}, got)
	}
}

func TestHunterFromViperNativeAndNestedReferencesAreOwned(t *testing.T) {
	input := pureHunterPolicy()
	input.StorageProtection = "encrypted"
	input.StorageKeys = securestore.KeyConfig{Active: securestore.KeyRef{ID: "active", File: "/not-opened/active"}, Prior: []securestore.KeyRef{{ID: "prior", File: "/not-opened/prior"}}, LegacyID: "prior"}
	got, err := readHunterPolicy(&input)
	require.NoError(t, err)
	want, err := filterpolicy.NormalizeHunter(input)
	require.NoError(t, err)
	require.Equal(t, want, got)
	input.StorageKeys.Prior[0].ID = "mutated"
	require.Equal(t, "prior", got.StorageKeys.Prior[0].ID)
	got.StorageKeys.Prior[0].File = "mutated"
	require.Equal(t, "/not-opened/prior", input.StorageKeys.Prior[0].File)

	values := hunterPolicyValues()
	values["storage_protection"] = "encrypted"
	values["storage_keys"] = map[string]any{"ACTIVE": &securestore.KeyRef{ID: "active", File: "/not-opened/active"}, "Prior": []*securestore.KeyRef{{ID: "prior", File: "/not-opened/prior"}}, "LegacyID": "prior", "ignored": true}
	got, err = readHunterPolicy(values)
	require.NoError(t, err)
	require.Equal(t, "prior", got.StorageKeys.LegacyID)
	require.Equal(t, "prior", got.StorageKeys.Prior[0].ID)
	for _, replicas := range []any{[]failover.Endpoint{{Address: "replica.example:55555"}}, []*failover.Endpoint{{Address: "replica.example:55555"}}, []any{map[string]any{"address": "replica.example:55555", "TLS_SERVER_NAME": "replica.example"}}} {
		values := hunterPolicyValues()
		values["replicas"] = replicas
		_, err := readHunterPolicy(values)
		require.ErrorContains(t, err, "hunters cannot sign or replicate authority policy", "well-typed replicas must reach the existing role check")
	}
}

func TestHunterFromViperNestedTypesAndRoleRestrictions(t *testing.T) {
	for _, test := range []struct {
		field string
		value any
		path  string
	}{
		{"replicas", "replica:55555", "replicas"},
		{"replicas", []any{nil}, "replicas[0]"},
		{"replicas", []any{map[string]any{"address": true}}, "replicas[0].address"},
		{"replicas", []any{map[string]any{"tls_server_name": 1}}, "replicas[0].tls_server_name"},
		{"storage_keys", map[string]any{"active": nil}, "storage_keys.active"},
		{"storage_keys", map[string]any{"active": map[string]any{"id": 1}}, "storage_keys.active.id"},
		{"storage_keys", map[string]any{"active": map[string]any{"file": false}}, "storage_keys.active.file"},
		{"storage_keys", map[string]any{"prior": nil}, "storage_keys.prior"},
		{"storage_keys", map[string]any{"prior": []any{nil}}, "storage_keys.prior[0]"},
		{"storage_keys", map[string]any{"prior": []any{map[string]any{"id": true}}}, "storage_keys.prior[0].id"},
		{"storage_keys", map[string]any{"legacyid": false}, "storage_keys.legacyid"},
	} {
		t.Run(test.path, func(t *testing.T) {
			values := hunterPolicyValues()
			values[test.field] = test.value
			_, err := readHunterPolicy(values)
			require.ErrorContains(t, err, test.path)
		})
	}
	values := hunterPolicyValues()
	values["signing_key"] = "/not-opened/signing"
	_, err := readHunterPolicy(values)
	require.ErrorContains(t, err, "hunters cannot sign or replicate authority policy")
	values = hunterPolicyValues()
	values["owner"], values["startup"], values["storage_protection"] = "li", "cached", "encrypted"
	values["storage_keys"] = securestore.KeyConfig{Active: securestore.KeyRef{ID: "active", File: "/not-opened/active"}}
	_, err = readHunterPolicy(values)
	require.ErrorContains(t, err, "LI-owned capture requires startup wait")
}

func TestHunterFromViperSelectedYAMLTypedValuesAndPrivacy(t *testing.T) {
	for _, bad := range []string{"true", "1.25", "null", "[secret]", "{secret: secret}"} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  filter_policy:\n    mode: shared\n    domain: "+bad+"\n")))
		_, err := filterpolicy.HunterFromViper(v, "hunter")
		require.ErrorContains(t, err, "domain")
		require.NotContains(t, err.Error(), "secret")
	}
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  filter_policy:\n    mode: shared\n    domain: capture\n    authority: authority\n    trusted_cert: /not-opened/trust\n    state_file: /not-created/state\n    sync_interval: 2s\n    storage_protection: encrypted\n    storage_keys:\n      active: {id: active, file: /not-opened/key}\n      prior: [{id: prior, file: /not-opened/prior}]\n      legacyid: prior\n")))
	got, err := filterpolicy.HunterFromViper(v, "hunter")
	require.NoError(t, err)
	want, err := filterpolicy.FromViper(v, "hunter")
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestHunterFromViperPriorBoundBeforeCopyAndSharedValidation(t *testing.T) {
	for _, typed := range []bool{false, true} {
		for _, count := range []int{securestore.MaxPriorKeys, securestore.MaxPriorKeys + 1} {
			t.Run(fmt.Sprintf("typed=%t/count=%d", typed, count), func(t *testing.T) {
				values := hunterPolicyValues()
				values["storage_protection"] = "encrypted"
				refs := make([]securestore.KeyRef, count)
				objects := make([]any, count)
				for index := range count {
					refs[index] = securestore.KeyRef{ID: fmt.Sprintf("prior%d", index), File: "/not-opened/SECRET-prior"}
					objects[index] = map[string]any{"id": refs[index].ID, "file": refs[index].File}
				}
				if typed {
					values["storage_keys"] = securestore.KeyConfig{Active: securestore.KeyRef{ID: "active", File: "/not-opened/SECRET-active"}, Prior: refs}
				} else {
					values["storage_keys"] = map[string]any{"active": map[string]any{"id": "active", "file": "/not-opened/SECRET-active"}, "prior": objects}
				}
				got, err := readHunterPolicy(values)
				if count == securestore.MaxPriorKeys {
					require.NoError(t, err)
					require.Len(t, got.StorageKeys.Prior, count)
				} else {
					require.ErrorContains(t, err, "hunter.filter_policy.storage_keys.prior supports at most four")
					require.NotContains(t, err.Error(), "SECRET")
				}
			})
		}
	}
	values := hunterPolicyValues()
	values["storage_protection"] = "encrypted"
	values["storage_keys"] = map[string]any{"active": map[string]any{"id": "active", "file": "/not-opened/SECRET-active"}, "prior": []any{map[string]any{"id": "SECRET/invalid", "file": "/not-opened/SECRET-prior"}}}
	_, err := readHunterPolicy(values)
	require.ErrorContains(t, err, "valid key ID")
	require.NotContains(t, err.Error(), "SECRET")
	// The existing key bound must not accidentally become a replica-list cap.
	values = hunterPolicyValues()
	values["replicas"] = make([]failover.Endpoint, securestore.MaxPriorKeys+1)
	_, err = readHunterPolicy(values)
	require.EqualError(t, err, "hunters cannot sign or replicate authority policy")
}
