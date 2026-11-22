package securestore

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateKeyConfigAllReferencesBeforeAnyRead(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "not-created", "active")
	base := KeyConfig{Active: KeyRef{ID: "active", File: missing}}
	for _, test := range []struct {
		name string
		edit func(*KeyConfig)
		want string
	}{
		{"active ID", func(c *KeyConfig) { c.Active.ID = "bad/id" }, "valid key ID"},
		{"active path", func(c *KeyConfig) { c.Active.File = "" }, "valid key ID"},
		{"NUL path", func(c *KeyConfig) { c.Active.File = "path\x00tail" }, "valid key ID"},
		{"prior ID", func(c *KeyConfig) { c.Prior = []KeyRef{{ID: "bad/id", File: missing}} }, "valid key ID"},
		{"prior path", func(c *KeyConfig) { c.Prior = []KeyRef{{ID: "prior"}} }, "valid key ID"},
		{"too many", func(c *KeyConfig) { c.Prior = make([]KeyRef, MaxPriorKeys+1) }, "four prior"},
		{"active duplicate", func(c *KeyConfig) { c.Prior = []KeyRef{c.Active} }, "duplicate encryption key ID"},
		{"prior duplicate", func(c *KeyConfig) { c.Prior = []KeyRef{{ID: "prior", File: missing}, {ID: "prior", File: missing}} }, "duplicate encryption key ID"},
		{"legacy membership", func(c *KeyConfig) { c.LegacyID = "absent" }, "legacy key ID is not configured"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := base
			test.edit(&cfg)
			require.ErrorContains(t, ValidateKeyConfig(cfg), test.want)
			_, err := LoadKeyring(cfg)
			require.ErrorContains(t, err, test.want, "later invalid references must reject before reading the missing active file")
			require.NotContains(t, err.Error(), missing)
		})
	}
}

func TestValidateKeyConfigPureBoundsAndOwnership(t *testing.T) {
	cfg := KeyConfig{Active: KeyRef{ID: strings.Repeat("A", MaxKeyIDBytes), File: "/not-opened/active"}, Prior: []KeyRef{{ID: "one", File: "/not-opened/one"}, {ID: "two", File: "/not-opened/two"}, {ID: "three", File: "/not-opened/three"}, {ID: "four", File: "/not-opened/four"}}, LegacyID: "four"}
	before := cfg
	before.Prior = append([]KeyRef(nil), cfg.Prior...)
	require.NoError(t, ValidateKeyConfig(cfg))
	require.Equal(t, before, cfg)
	cfg.LegacyID = cfg.Active.ID
	require.NoError(t, ValidateKeyConfig(cfg))
	cfg.Active.ID += "A"
	require.ErrorContains(t, ValidateKeyConfig(cfg), "valid key ID")
}

func TestValidateKeyConfigLeavesMaterialChecksInLoader(t *testing.T) {
	active := cryptoKey(t, "active", 11)
	cfg := KeyConfig{Active: active, Prior: []KeyRef{{ID: "prior", File: active.File}}}
	require.NoError(t, ValidateKeyConfig(cfg), "same paths/material cannot be decided by reference validation")
	_, err := LoadKeyring(cfg)
	require.ErrorContains(t, err, "key material is duplicated")
	cfg = KeyConfig{Active: active}
	ring, err := LoadKeyring(cfg)
	require.NoError(t, err)
	require.NotNil(t, ring)
}
