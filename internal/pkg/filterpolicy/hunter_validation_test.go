package filterpolicy_test

import (
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func pureHunterPolicy() filterpolicy.Config {
	return filterpolicy.Config{Mode: "shared", Domain: "capture", AuthorityID: "authority", TrustedCertFile: "/not-opened/authority.pem", StateFile: "/not-created/policy.state"}
}

func TestNormalizeHunterPolicyDefaultsAndPermittedProfiles(t *testing.T) {
	got, err := filterpolicy.NormalizeHunter(filterpolicy.Config{})
	require.NoError(t, err)
	require.Equal(t, filterpolicy.Config{Mode: "processor"}, got)
	for _, test := range []struct {
		name string
		edit func(*filterpolicy.Config)
	}{
		{"default shared", func(*filterpolicy.Config) {}},
		{"cached shared", func(c *filterpolicy.Config) { c.Startup = "cached" }},
		{"local shared", func(c *filterpolicy.Config) { c.Startup = "local" }},
		{"mode normalization", func(c *filterpolicy.Config) { c.Mode = " SHARED " }},
		{"maximum duration", func(c *filterpolicy.Config) { c.SyncInterval = time.Duration(1<<63 - 1) }},
		{"encrypted shared", func(c *filterpolicy.Config) {
			c.StorageProtection = "encrypted"
			c.StorageKeys.Active = securestore.KeyRef{ID: "key", File: "/not-opened/key"}
		}},
		{"LI wait", func(c *filterpolicy.Config) {
			c.Owner, c.StorageProtection = "li", "encrypted"
			c.StorageKeys.Active = securestore.KeyRef{ID: "key", File: "/not-opened/key"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := pureHunterPolicy()
			test.edit(&input)
			before := input
			want, err := filterpolicy.Normalize(input)
			require.NoError(t, err)
			got, err := filterpolicy.NormalizeHunter(input)
			require.NoError(t, err, "normalization must not load referenced trust/storage files")
			require.Equal(t, want, got, "accepted profiles keep the existing defaults")
			require.Equal(t, before, input)
			require.Equal(t, "shared", got.Mode)
			require.Positive(t, got.SyncInterval)
		})
	}
}

func TestNormalizeHunterPolicyRejectsExistingRoleAndConfigErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*filterpolicy.Config)
		want string
	}{
		{"mode", func(c *filterpolicy.Config) { c.Mode = "invalid" }, "mode must be processor or shared"},
		{"owner", func(c *filterpolicy.Config) { c.Owner = "invalid" }, "owner must be shared or li"},
		{"processor mixed settings", func(c *filterpolicy.Config) {
			*c = filterpolicy.Config{Mode: "processor", SyncInterval: -time.Nanosecond}
		}, "shared filter policy settings require mode shared"},
		{"duration", func(c *filterpolicy.Config) { c.SyncInterval = -time.Nanosecond }, "sync_interval must be positive"},
		{"domain", func(c *filterpolicy.Config) { c.Domain = "" }, "requires bounded domain"},
		{"authority", func(c *filterpolicy.Config) { c.AuthorityID = "" }, "requires bounded domain"},
		{"trust reference", func(c *filterpolicy.Config) { c.TrustedCertFile = "" }, "requires bounded domain"},
		{"state reference", func(c *filterpolicy.Config) { c.StateFile = "" }, "requires bounded domain"},
		{"startup", func(c *filterpolicy.Config) { c.Startup = "invalid" }, "startup must be wait, cached or local"},
		{"private key", func(c *filterpolicy.Config) { c.StorageKeys.Active.ID = "key" }, "private policy storage forbids encryption key references"},
		{"encrypted missing key", func(c *filterpolicy.Config) { c.StorageProtection = "encrypted" }, "encrypted policy storage requires active storage_keys"},
		{"signing", func(c *filterpolicy.Config) { c.SigningKeyFile = "/not-opened/signing.key" }, "hunters cannot sign or replicate authority policy"},
		{"replicas", func(c *filterpolicy.Config) { c.Replicas = []failover.Endpoint{{Address: "replica:55555"}} }, "hunters cannot sign or replicate authority policy"},
		{"LI cached", func(c *filterpolicy.Config) {
			c.Owner, c.Startup, c.StorageProtection = "li", "cached", "encrypted"
			c.StorageKeys.Active = securestore.KeyRef{ID: "key", File: "/not-opened/key"}
		}, "LI-owned capture requires startup wait for a fresh signed revision"},
		{"LI local", func(c *filterpolicy.Config) {
			c.Owner, c.Startup, c.StorageProtection = "li", "local", "encrypted"
			c.StorageKeys.Active = securestore.KeyRef{ID: "key", File: "/not-opened/key"}
		}, "LI-owned capture requires startup wait for a fresh signed revision"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := pureHunterPolicy()
			test.edit(&input)
			_, err := filterpolicy.NormalizeHunter(input)
			require.ErrorContains(t, err, test.want)
		})
	}
}

func TestNormalizeHunterPolicyForbiddenReplicasNeverEchoValues(t *testing.T) {
	for _, replicas := range [][]failover.Endpoint{
		{{Address: "https://operator:SECRET@example.test:55555"}},
		{{Address: "replica:55555", TLSServerName: "operator:SECRET@example.test"}},
		{{Address: "SECRET.example.test:55555"}, {Address: "SECRET.example.test:55555"}},
		{{Address: "SECRET.example.test:55555", TLSServerName: "first.example.test"}, {Address: "SECRET.example.test:55555", TLSServerName: "second.example.test"}},
	} {
		input := pureHunterPolicy()
		input.Mode = " SHARED "
		input.Replicas = replicas
		_, err := filterpolicy.NormalizeHunter(input)
		require.EqualError(t, err, "hunters cannot sign or replicate authority policy")
		require.NotContains(t, err.Error(), "SECRET")
		require.Equal(t, replicas, input.Replicas, "validation must not clear the caller's profile")
		// Processor normalization retains its existing endpoint diagnostics;
		// only the hunter's forbidden-role path skips replica interpretation.
		_, err = filterpolicy.Normalize(input)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "secret")
	}
	for _, mode := range []string{"processor", "invalid", ""} {
		input := filterpolicy.Config{Mode: mode, Replicas: []failover.Endpoint{{Address: "SECRET-invalid"}}}
		_, want := filterpolicy.Normalize(input)
		_, got := filterpolicy.NormalizeHunter(input)
		require.Error(t, want)
		require.EqualError(t, got, want.Error(), "mode validation retains its existing priority")
		require.NotContains(t, got.Error(), "SECRET")
	}
}

func TestNormalizeHunterPolicyPreflightsAllEncryptedReferences(t *testing.T) {
	base := pureHunterPolicy()
	base.StorageProtection = "encrypted"
	base.StorageKeys.Active = securestore.KeyRef{ID: "active", File: "/not-opened/SECRET-active"}
	for _, test := range []struct {
		name string
		edit func(*securestore.KeyConfig)
		want string
	}{
		{"active ID", func(c *securestore.KeyConfig) { c.Active.ID = "SECRET/invalid" }, "valid key ID"},
		{"prior ID", func(c *securestore.KeyConfig) {
			c.Prior = []securestore.KeyRef{{ID: "SECRET/invalid", File: "/not-opened/prior"}}
		}, "valid key ID"},
		{"prior file", func(c *securestore.KeyConfig) { c.Prior = []securestore.KeyRef{{ID: "prior"}} }, "valid key ID"},
		{"duplicate active", func(c *securestore.KeyConfig) { c.Prior = []securestore.KeyRef{c.Active} }, "duplicate encryption key ID"},
		{"duplicate prior", func(c *securestore.KeyConfig) {
			c.Prior = []securestore.KeyRef{{ID: "prior", File: "/not-opened/one"}, {ID: "prior", File: "/not-opened/two"}}
		}, "duplicate encryption key ID"},
		{"legacy", func(c *securestore.KeyConfig) { c.LegacyID = "SECRET-unconfigured" }, "legacy key ID is not configured"},
		{"five prior", func(c *securestore.KeyConfig) { c.Prior = make([]securestore.KeyRef, securestore.MaxPriorKeys+1) }, "four prior"},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := base
			test.edit(&input.StorageKeys)
			_, err := filterpolicy.NormalizeHunter(input)
			require.ErrorContains(t, err, test.want)
			require.NotContains(t, err.Error(), "SECRET")
			_, err = filterpolicy.Normalize(input)
			require.NoError(t, err, "processor normalization's existing behavior stays unchanged")
		})
	}
	for _, count := range []int{0, securestore.MaxPriorKeys} {
		input := base
		for index := range count {
			input.StorageKeys.Prior = append(input.StorageKeys.Prior, securestore.KeyRef{ID: string(rune('a' + index)), File: "/not-opened/prior"})
		}
		input.StorageKeys.LegacyID = "active"
		got, err := filterpolicy.NormalizeHunter(input)
		require.NoError(t, err, "valid unopened references need no file access")
		require.Equal(t, input.StorageKeys, got.StorageKeys)
	}
}
