package eventconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func reassemblyViper(t *testing.T) *viper.Viper {
	t.Helper()
	t.Setenv(reassemblyRetainedSetting.Environment, "")
	require.NoError(t, os.Unsetenv(reassemblyRetainedSetting.Environment))
	v := viper.New()
	v.SetConfigType("yaml")
	return v
}
func TestReassemblyPolicyDefaultsOwnershipAndExplicitZero(t *testing.T) {
	v := reassemblyViper(t)
	policy, err := ResolveReassembly(v)
	require.NoError(t, err)
	require.Equal(t, uint64(64<<20), policy.MaxRetainedBytes)
	defaults := Default()
	require.Equal(t, policy, defaults.EffectiveReassembly())
	defaults.Reassembly = nil
	require.Equal(t, policy, defaults.EffectiveReassembly())
	require.NoError(t, defaults.Validate())
	clone := defaults.Clone()
	require.NotNil(t, clone.Reassembly)
	clone.Reassembly.MaxRetainedBytes = 37
	require.Equal(t, policy, defaults.EffectiveReassembly())
	require.NotEqual(t, clone.Fingerprint(), defaults.Fingerprint())
	defaults.Reassembly = &ReassemblyPolicy{}
	require.ErrorContains(t, defaults.Validate(), reassemblyRetainedSetting.Key)
	_, err = Resolve(&defaults)
	require.Error(t, err)
	supplied := Default()
	owned, err := Resolve(&supplied)
	require.NoError(t, err)
	supplied.Reassembly.MaxRetainedBytes = 1
	require.Equal(t, policy, owned.EffectiveReassembly())
}
func TestReassemblyPolicyStrictConfigurationAndEnvironment(t *testing.T) {
	valid := []string{"1", "67108864", strconv.FormatUint(math.MaxUint64, 10)}
	for _, text := range valid {
		t.Run(text, func(t *testing.T) {
			v := reassemblyViper(t)
			require.NoError(t, v.ReadConfig(strings.NewReader("events:\n  reassembly:\n    max_retained_bytes: \""+text+"\"\n")))
			policy, err := ResolveReassembly(v)
			require.NoError(t, err)
			want, e := strconv.ParseUint(text, 10, 64)
			require.NoError(t, e)
			require.Equal(t, want, policy.MaxRetainedBytes)
			require.NoError(t, FromViper(v).Validate())
		})
	}
	for _, raw := range []string{"0", "-1", "+1", "1.5", "1e3", "0x40", " 17", "17 ", "true", "18446744073709551616", "credential-never-echo", ""} {
		t.Run("env_"+raw, func(t *testing.T) {
			v := reassemblyViper(t)
			t.Setenv(reassemblyRetainedSetting.Environment, raw)
			_, err := ResolveReassembly(v)
			require.Error(t, err)
			require.ErrorContains(t, err, reassemblyRetainedSetting.Key)
			if raw == "credential-never-echo" {
				require.NotContains(t, err.Error(), raw)
			}
			require.Error(t, FromViper(v).Validate())
		})
	}
	for _, raw := range []string{"0", "-1", "true", "1.5", "null", "[]", "{}", "\"+1\"", "\"1e3\"", "\"\""} {
		t.Run("yaml_"+raw, func(t *testing.T) {
			v := reassemblyViper(t)
			require.NoError(t, v.ReadConfig(strings.NewReader("events:\n  reassembly:\n    max_retained_bytes: "+raw+"\n")))
			_, err := ResolveReassembly(v)
			require.Error(t, err)
			require.Error(t, FromViper(v).Validate())
		})
	}
}
func TestReassemblyPolicyEnvironmentOverridesInvalidFileAndIsPure(t *testing.T) {
	v := reassemblyViper(t)
	require.NoError(t, v.ReadConfig(strings.NewReader("events:\n  reassembly:\n    max_retained_bytes: false\n")))
	before := v.AllSettings()
	t.Setenv(reassemblyRetainedSetting.Environment, "12345")
	policy, err := ResolveReassembly(v)
	require.NoError(t, err)
	require.Equal(t, uint64(12345), policy.MaxRetainedBytes)
	require.Equal(t, before, v.AllSettings())
	require.NoError(t, FromViper(v).Validate())
}
func TestReassemblyPolicyLoadedNullAncestorCannotSelectDefaults(t *testing.T) {
	for _, text := range []string{"events: null\n", "events:\n  reassembly: null\n", "events:\n  reassembly:\n    max_retained_bytes: null\n"} {
		v := reassemblyViper(t)
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(text), 0600))
		if text == "events: null\n" {
			require.ErrorContains(t, cmdutil.LoadConfigFile(v, path), "configuration alias \"events\" must be an object")
			continue
		}
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
		_, err := ResolveReassembly(v)
		require.Error(t, err)
		require.Error(t, FromViper(v).Validate())
	}
}
func TestReassemblyPolicyFingerprintIncludesEffectiveLimit(t *testing.T) {
	a := Default()
	legacy := a
	legacy.Reassembly = nil
	require.Equal(t, a.Fingerprint(), legacy.Fingerprint())
	b := a.Clone()
	b.Reassembly.MaxRetainedBytes++
	require.NotEqual(t, a.Fingerprint(), b.Fingerprint())
	// The serialized policy member changes the digest independently of the
	// analysis revision that also distinguishes pre-use connection and
	// association expiry.
	payload, err := json.Marshal(a.Clone())
	require.NoError(t, err)
	require.Contains(t, string(payload), "Reassembly")
	// Preserve the former serialized member order when comparing the previous
	// policy shape, so the changed identity is caused by the new policy member.
	old := a.Clone()
	oldPayload, err := json.Marshal(struct {
		DNS       any
		SSH       any
		DHCP      any
		NTP       any
		Inventory any
	}{old.DNS, old.SSH, old.DHCP, old.NTP, old.Inventory})
	require.NoError(t, err)
	oldDigest := sha256.Sum256(append([]byte(AnalysisRevision+"\x00"), oldPayload...))
	require.NotEqual(t, a.Fingerprint(), AnalysisRevision+":"+hex.EncodeToString(oldDigest[:]))
	require.Equal(t, "network-observations-v13", AnalysisRevision)
	previousDigest := sha256.Sum256(append([]byte("network-observations-v12\x00"), payload...))
	require.NotEqual(t, a.Fingerprint(), "network-observations-v12:"+hex.EncodeToString(previousDigest[:]))
}
