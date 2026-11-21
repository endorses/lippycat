package cmdutil

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestInterfaceDomainsStrictNativeTypesAndOwnedMap(t *testing.T) {
	for _, raw := range []any{map[string]any{"zero": 0, "max": uint64(math.MaxUint32), "text": "0007"}, map[string]mediaadmission.DomainID{"zero": 0, "max": math.MaxUint32, "text": 7}} {
		got, err := ParseInterfaceDomains(raw)
		require.NoError(t, err)
		require.Equal(t, map[string]mediaadmission.DomainID{"zero": 0, "max": math.MaxUint32, "text": 7}, got)
	}
	original := map[string]mediaadmission.DomainID{"eth0": 1}
	got, err := ParseInterfaceDomains(original)
	require.NoError(t, err)
	original["eth0"] = 2
	require.EqualValues(t, 1, got["eth0"])
	got["eth0"] = 3
	require.EqualValues(t, 2, original["eth0"])
	got, err = ParseInterfaceDomains(map[string]any{})
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Empty(t, got)
	for _, raw := range []any{nil, []any{}, "eth0:1", map[any]any{true: 7}, map[any]any{7: 7}, map[string]any{"": 7}} {
		_, err := ParseInterfaceDomains(raw)
		require.Error(t, err)
	}
	for _, raw := range []any{true, false, float64(1), 1.5, -1, int64(-1), uint64(math.MaxUint32) + 1, uint64(math.MaxUint64), "+1", "-1", "1.0", "0x10", " 1", "1 ", "", nil, []any{1}, map[string]any{"n": 1}} {
		_, err := ParseInterfaceDomains(map[string]any{"eth0": raw})
		require.Error(t, err, "invalid value type %T", raw)
	}
}

func TestInterfaceDomainsReadPreservesDefaultsAndTypedOverrides(t *testing.T) {
	v := viper.New()
	got, err := ReadInterfaceDomains(v, "hunter.voip.interface_domains")
	require.NoError(t, err)
	require.Nil(t, got)
	v.Set("hunter.voip.interface_domains", map[string]mediaadmission.DomainID{"eth0": math.MaxUint32})
	got, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
	require.NoError(t, err)
	require.EqualValues(t, math.MaxUint32, got["eth0"])
	v.Set("hunter.voip.interface_domains", map[string]any{})
	got, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
	require.NoError(t, err)
	require.NotNil(t, got)
	require.Empty(t, got)
}

func TestInterfaceDomainsSelectedYAMLRejectsCoercionBeforeAdmission(t *testing.T) {
	for _, prefix := range []string{"hunter.voip", "tap.voip", "hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		for _, raw := range []string{"true", "1.5", "-1", "4294967296", "'+1'", "'-1'", "null", "[]", "{}"} {
			t.Run(prefix+"/"+raw, func(t *testing.T) {
				v := viper.New()
				path := filepath.Join(t.TempDir(), "selected.yaml")
				require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML(prefix, "interface_domains:\n  eth0: "+raw+"\n")), 0600))
				require.NoError(t, LoadConfigFile(v, path))
				// The physical map must fail before it can become domain zero/one in a
				// native router or be passed to a session/backend constructor.
				_, err := ReadInterfaceDomains(v, prefix+".interface_domains")
				require.ErrorContains(t, err, prefix+".interface_domains")
			})
		}
	}
}

func TestInterfaceDomainsSelectedYAMLRetainsWrongKeyProvenance(t *testing.T) {
	for _, prefix := range []string{"voip", "hunter.voip", "tap.voip", "voip.rtp_ebpf", "hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		for _, key := range []string{"true", "7", "null"} {
			t.Run(prefix+"/"+key, func(t *testing.T) {
				v := viper.New()
				path := filepath.Join(t.TempDir(), "selected.yaml")
				// Use ordinary nested objects, including an alias/merge, so the loader
				// must inspect the actual YAML keys before Viper stringifies them.
				parts := strings.Split(prefix, ".")
				var text strings.Builder
				for i, p := range parts {
					text.WriteString(strings.Repeat("  ", i) + p + ":\n")
				}
				text.WriteString(strings.Repeat("  ", len(parts)) + "interface_domains:\n" + strings.Repeat("  ", len(parts)+1) + key + ": 7\n")
				require.NoError(t, os.WriteFile(path, []byte(text.String()), 0600))
				require.NoError(t, LoadConfigFile(v, path))
				canonical := prefix
				if strings.HasPrefix(prefix, "voip") {
					canonical = "hunter." + prefix
				}
				_, err := ReadInterfaceDomains(v, canonical+".interface_domains")
				require.ErrorContains(t, err, "string interface names")
				// A later pathname replacement is not a new selected source.
				require.NoError(t, os.WriteFile(path, []byte("unrelated: true\n"), 0600))
				_, err = ReadInterfaceDomains(v, canonical+".interface_domains")
				require.Error(t, err)
				v.Set(canonical+".interface_domains", map[string]mediaadmission.DomainID{"replacement": math.MaxUint32})
				got, err := ReadInterfaceDomains(v, canonical+".interface_domains")
				require.NoError(t, err)
				require.Equal(t, map[string]mediaadmission.DomainID{"replacement": math.MaxUint32}, got)
			})
		}
	}
}

func TestInterfaceDomainsDirectViperCompatibilityBoundary(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  voip:\n    interface_domains:\n      7: 9\n")))
	// Direct ReadConfig has already erased the native key type. Unlike the
	// selected loader, no source snapshot can distinguish this from quoted "7".
	got, err := ReadInterfaceDomains(v, "hunter.voip.interface_domains")
	require.NoError(t, err)
	require.EqualValues(t, 9, got["7"])
	// Values remain strict even without a selected-file snapshot.
	v.Set("hunter.voip.interface_domains", map[string]any{"eth0": true})
	_, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
	require.Error(t, err)
}

func TestMediaAdmissionUsesStrictInterfaceDomainMap(t *testing.T) {
	for _, prefix := range []string{"hunter.voip.rtp_ebpf", "tap.voip.rtp_ebpf"} {
		v := viper.New()
		cmd := &cobra.Command{Use: "voip"}
		RegisterMediaAdmissionFlags(cmd, v, prefix)
		v.Set(prefix+".interface_domains", map[string]any{"eth0": uint64(math.MaxUint32) + 1})
		_, err := ReadMediaAdmissionConfig(v, prefix)
		require.ErrorContains(t, err, "interface_domains")
		v.Set(prefix+".interface_domains", map[string]mediaadmission.DomainID{"veth.7": math.MaxUint32, "eth0": 0})
		got, err := ReadMediaAdmissionConfig(v, prefix)
		require.NoError(t, err)
		require.False(t, got.Enabled)
		require.EqualValues(t, math.MaxUint32, got.InterfaceDomains["veth.7"])
		require.EqualValues(t, 0, got.InterfaceDomains["eth0"])
	}
}

func interfaceDomainsYAML(prefix, leaf string) string {
	var text strings.Builder
	parts := strings.Split(prefix, ".")
	for i, part := range parts {
		text.WriteString(strings.Repeat("  ", i) + part + ":\n")
	}
	for _, line := range strings.Split(strings.TrimSuffix(leaf, "\n"), "\n") {
		text.WriteString(strings.Repeat("  ", len(parts)) + line + "\n")
	}
	return text.String()
}

func TestInterfaceDomainsOverridesAndReloadNeverBorrowFileKeyShape(t *testing.T) {
	for _, beforeLoad := range []bool{false, true} {
		t.Run(map[bool]string{false: "override after load", true: "equal override before load"}[beforeLoad], func(t *testing.T) {
			v := viper.New()
			path := filepath.Join(t.TempDir(), "selected.yaml")
			require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML("hunter.voip", "interface_domains:\n  true: 7\n")), 0600))
			override := map[string]any{"true": 7}
			if beforeLoad {
				v.Set("hunter.voip.interface_domains", override)
			}
			require.NoError(t, LoadConfigFile(v, path))
			if !beforeLoad {
				v.Set("hunter.voip.interface_domains", override)
			}
			got, err := ReadInterfaceDomains(v, "hunter.voip.interface_domains")
			require.NoError(t, err)
			require.EqualValues(t, 7, got["true"])
			v.Set("hunter.voip.interface_domains", map[string]any{"true": false})
			_, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
			require.Error(t, err)
			v.Set("hunter.voip.interface_domains", nil)
			require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML("hunter.voip", "interface_domains:\n  quoted: 0\n")), 0600))
			require.NoError(t, LoadConfigFile(v, path))
			got, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
			require.NoError(t, err)
			require.EqualValues(t, 0, got["quoted"])
			require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML("hunter.voip", "interface_domains:\n  7: 9\n")), 0600))
			require.NoError(t, LoadConfigFile(v, path))
			_, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
			require.ErrorContains(t, err, "string interface names")
			next := filepath.Join(t.TempDir(), "fresh.yaml")
			require.NoError(t, os.WriteFile(next, []byte(interfaceDomainsYAML("hunter.voip", "interface_domains: {}\n")), 0600))
			require.NoError(t, LoadConfigFile(v, next))
			got, err = ReadInterfaceDomains(v, "hunter.voip.interface_domains")
			require.NoError(t, err)
			require.Empty(t, got)
		})
	}
}

func TestInterfaceDomainsNullAndMalformedParentsCanBeOverridden(t *testing.T) {
	for _, leaf := range []string{"voip: null\n", "voip: false\n", "voip:\n  interface_domains: null\n"} {
		v := viper.New()
		path := filepath.Join(t.TempDir(), "selected.yaml")
		require.NoError(t, os.WriteFile(path, []byte(interfaceDomainsYAML("tap", leaf)), 0600))
		require.NoError(t, LoadConfigFile(v, path))
		_, err := ReadInterfaceDomains(v, "tap.voip.interface_domains")
		require.Error(t, err)
		v.Set("tap.voip.interface_domains", map[string]mediaadmission.DomainID{"eth0": math.MaxUint32})
		got, err := ReadInterfaceDomains(v, "tap.voip.interface_domains")
		require.NoError(t, err)
		require.EqualValues(t, math.MaxUint32, got["eth0"])
	}
}

func TestInterfaceDomainsDottedAndHybridSourceKeysRemainStrict(t *testing.T) {
	for _, text := range []string{
		"tap.voip.interface_domains: {true: 7}\n",
		"tap.voip: {interface_domains: {7: 9}}\n",
		"tap: {voip.interface_domains: {true: 7}}\n",
		"defaults: &domains {true: 7}\ntap: {voip: {interface_domains: {<<: *domains}}}\n",
		"hunter.voip.interface_domains: {true: 7}\n",
	} {
		v := viper.New()
		path := filepath.Join(t.TempDir(), "selected.yaml")
		require.NoError(t, os.WriteFile(path, []byte(text), 0600))
		err := LoadConfigFile(v, path)
		if err != nil {
			require.Contains(t, err.Error(), "configuration alias")
			continue
		} // Existing hunter alias-parent shape rejection.
		_, err = ReadInterfaceDomains(v, "tap.voip.interface_domains")
		require.Error(t, err, text)
	}
}
