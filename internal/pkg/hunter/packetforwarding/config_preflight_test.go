//go:build hunter || all

package packetforwarding

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestNormalizePacketProfileRejectsIneffectiveBestEffortSettings(t *testing.T) {
	for _, spool := range []SpoolConfig{
		{ExhaustionPolicy: "drop_oldest"}, {ExhaustionPolicy: "drop_new"},
		{Keys: securestore.KeyConfig{Active: securestore.KeyRef{ID: "active"}}},
		{Keys: securestore.KeyConfig{Active: securestore.KeyRef{File: "/not-read/key"}}},
		{Keys: securestore.KeyConfig{Prior: []securestore.KeyRef{{}}}},
		{Keys: securestore.KeyConfig{LegacyID: "legacy"}},
	} {
		_, err := (Config{Spool: spool}).Normalize()
		require.ErrorContains(t, err, "require reliable packet delivery")
	}
	got, err := (Config{Spool: SpoolConfig{Keys: securestore.KeyConfig{Prior: []securestore.KeyRef{}}}}).Normalize()
	require.NoError(t, err, "empty typed list remains omission")
	require.Equal(t, "best_effort", got.DeliveryProfile)
}

func TestNormalizePacketProfilePreflightsStorageAndReceiptShapes(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"destination size", func(c *Config) { c.DestinationID = strings.Repeat("a", 257) }, "destination_id"},
		{"destination UTF8", func(c *Config) { c.DestinationID = "\xff" }, "destination_id"},
		{"destination NUL", func(c *Config) { c.DestinationID = "a\x00b" }, "destination_id"},
		{"destination whitespace", func(c *Config) { c.DestinationID = "a b" }, "destination_id"},
		{"destination control", func(c *Config) { c.DestinationID = "a\x01b" }, "destination_id"},
		{"certificate path", func(c *Config) { c.TrustedCert = "bad\x00path" }, "trusted receipt certificate"},
		{"directory", func(c *Config) { c.Spool.Directory = "" }, "spool directory"},
		{"NUL directory", func(c *Config) { c.Spool.Directory = "bad\x00path" }, "spool directory"},
		{"protection", func(c *Config) { c.Spool.Protection = "unknown" }, "private or encrypted"},
		{"private active", func(c *Config) { c.Spool.Protection = "private" }, "private packet storage forbids"},
		{"private legacy", func(c *Config) {
			c.Spool.Protection, c.Spool.Keys = "private", securestore.KeyConfig{LegacyID: "legacy"}
		}, "private packet storage forbids"},
		{"missing active", func(c *Config) { c.Spool.Keys = securestore.KeyConfig{} }, "valid key ID"},
		{"invalid prior", func(c *Config) { c.Spool.Keys.Prior = []securestore.KeyRef{{ID: "bad/id", File: "/not-read/prior"}} }, "valid key ID"},
		{"duplicate", func(c *Config) { c.Spool.Keys.Prior = []securestore.KeyRef{c.Spool.Keys.Active} }, "duplicate encryption key ID"},
		{"legacy", func(c *Config) { c.Spool.Keys.LegacyID = "absent" }, "legacy key ID is not configured"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := resourceTestConfig()
			test.edit(&cfg)
			_, err := cfg.Normalize()
			require.ErrorContains(t, err, test.want)
		})
	}
	cfg := resourceTestConfig()
	cfg.DestinationID = strings.Repeat("a", 256)
	cfg.Spool.Keys.Prior = []securestore.KeyRef{{ID: "prior", File: "/not-read/prior"}}
	cfg.Spool.Keys.LegacyID = "prior"
	got, err := cfg.Normalize()
	require.NoError(t, err, "valid references normalize without opening files")
	cfg.Spool.Keys.Prior[0].ID = "mutated"
	require.Equal(t, "prior", got.Spool.Keys.Prior[0].ID)
	require.Equal(t, packetspool.Receiver, got.AckScope)
	got.Spool.Keys.Prior[0].File = "mutated"
	require.Equal(t, "/not-read/prior", cfg.Spool.Keys.Prior[0].File)
}

func TestDirectSpoolConfigPreflightsBeforeReadingKeys(t *testing.T) {
	for _, test := range []struct {
		name   string
		source string
		edit   func(*Config)
		want   string
	}{
		{"source", "", func(*Config) {}, "bounded source"},
		{"source UTF8", "\xff", func(*Config) {}, "bounded source"},
		{"ack scope", "source", func(c *Config) { c.AckScope = "unknown" }, "ack scope"},
		{"destination", "source", func(c *Config) { c.DestinationID = "" }, "bounded destination"},
		{"directory", "source", func(c *Config) { c.Spool.Directory = "" }, "spool directory"},
		{"protection", "source", func(c *Config) { c.Spool.Protection = "unknown" }, "private or encrypted"},
		{"private legacy", "source", func(c *Config) {
			c.Spool.Protection, c.Spool.Keys = "private", securestore.KeyConfig{LegacyID: "legacy"}
		}, "forbids encryption keys"},
		{"later key", "source", func(c *Config) { c.Spool.Keys.Prior = []securestore.KeyRef{{ID: "bad/id", File: "/not-read/prior"}} }, "valid key ID"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := resourceTestConfig()
			cfg.AckScope = "receiver"
			test.edit(&cfg)
			_, err := cfg.SpoolConfig(test.source)
			require.ErrorContains(t, err, test.want)
			require.NotContains(t, err.Error(), "/not-read", "preflight must precede the missing active file")
		})
	}
	cfg := Config{DestinationID: "receiver", AckScope: "receiver", Spool: SpoolConfig{Directory: "/not-opened/raw", Protection: "private"}}
	got, err := cfg.SpoolConfig("source")
	require.NoError(t, err, "direct storage conversion retains existing independence from delivery profile/certificate")
	require.Equal(t, "source", got.SourceID)
	require.Equal(t, "private", got.Protection)
}
