//go:build processor || tap || all

package processor

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/stretchr/testify/require"
)

func TestPublisherMediaRulesPreflightRejectsBeforeStorage(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, test := range []struct {
		name string
		edit func(*MediaRulesConfig)
	}{
		{"disabled bounds", func(c *MediaRulesConfig) { c.MaxRules = -1 }},
		{"disabled grace", func(c *MediaRulesConfig) { c.TrailingGrace = -time.Second }},
		{"disabled timeout", func(c *MediaRulesConfig) { c.CallTimeout = -time.Second }},
		{"disabled source", func(c *MediaRulesConfig) { c.Sources = []MediaSourceMapping{{HunterID: "edge"}} }},
		{"disabled cardinality", func(c *MediaRulesConfig) {
			c.MaxEndpoints = 1
			c.Sources = []MediaSourceMapping{{HunterID: "a", Interface: "left"}, {HunterID: "b", Interface: "right"}}
		}},
		{"missing sources", func(c *MediaRulesConfig) { c.Enabled = true }},
		{"identity mismatch", func(c *MediaRulesConfig) {
			c.Enabled = true
			c.ProcessorID = "other"
			c.Sources = []MediaSourceMapping{{HunterID: "edge", Interface: "left"}}
		}},
		{"duplicate sources", func(c *MediaRulesConfig) {
			c.Sources = []MediaSourceMapping{{HunterID: "edge", Interface: "left"}, {HunterID: "edge", Interface: "left"}}
		}},
		{"wildcard conflict", func(c *MediaRulesConfig) {
			c.Sources = []MediaSourceMapping{{HunterID: "*", Interface: "left", Domain: 1}, {HunterID: "edge", Interface: "right", Domain: 2}}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "unopened")
			config := Config{ProcessorID: "publisher", ListenAddr: "127.0.0.1:0",
				FilterFile:   filepath.Join(root, "filters", "managed.yaml"),
				FilterPolicy: filterpolicy.Config{StateFile: filepath.Join(root, "policy", "state")},
				PacketCustody: PacketCustodyConfig{Enabled: true,
					Store: packetreceipt.StoreConfig{Directory: filepath.Join(root, "receipts")}},
			}
			test.edit(&config.MediaRules)
			p, err := New(config)
			require.ErrorContains(t, err, "media rules configuration")
			require.Nil(t, p)
			_, err = os.Stat(root)
			require.True(t, os.IsNotExist(err), "invalid media configuration must not acquire or create storage owners")
		})
	}
}

func TestPublisherMediaRulesPreflightPreservesSourceAndSecurityPriority(t *testing.T) {
	for _, test := range []struct {
		name, production, profile, want string
	}{
		{"security", "true", "", "requires TLS"},
		{"event destination", "", "reliable", "event_destination_id"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("LIPPYCAT_PRODUCTION", test.production)
			config := Config{ProcessorID: "publisher", ListenAddr: "127.0.0.1:0", EventIngressProfile: test.profile}
			_, original := New(config)
			require.ErrorContains(t, original, test.want)
			config.MediaRules.CallTimeout = -1
			_, err := New(config)
			require.EqualError(t, err, original.Error())
		})
	}
}

func TestPublisherMediaRulesNormalizeDefaultsWildcardsAndOwnership(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		input := MediaRulesConfig{Settings: mediarules.Settings{Enabled: enabled},
			Sources: []MediaSourceMapping{{HunterID: "*", Interface: "left", Domain: 0, HunterDomain: 0},
				{HunterID: "edge", Interface: "right", Domain: 0, HunterDomain: 0},
				{HunterID: "other", Interface: "full-width", Domain: 1<<32 - 1, HunterDomain: 1<<32 - 1}}}
		normalized, err := NormalizeMediaRulesConfig(input, "publisher")
		require.NoError(t, err)
		require.Equal(t, enabled, normalized.Enabled)
		require.Equal(t, "publisher", normalized.ProcessorID)
		require.Equal(t, 5*time.Second, normalized.TrailingGrace)
		require.Equal(t, 30*time.Minute, normalized.CallTimeout)
		require.Equal(t, input.Sources, normalized.Sources)
		input.Sources[0].Interface = "caller-mutated"
		require.Equal(t, "left", normalized.Sources[0].Interface)
		normalized.Sources[1].HunterID = "normalized-mutated"
		require.Equal(t, "edge", input.Sources[1].HunterID)
	}
	// A disabled publisher retains the existing identity replacement behavior.
	normalized, err := NormalizeMediaRulesConfig(MediaRulesConfig{Settings: mediarules.Settings{ProcessorID: "ignored-while-disabled"}}, "")
	require.NoError(t, err)
	require.Empty(t, normalized.ProcessorID)
	require.False(t, normalized.Enabled)
	require.Nil(t, normalized.Sources)
	_, err = NormalizeMediaRulesConfig(MediaRulesConfig{Settings: mediarules.Settings{Enabled: true}, Sources: []MediaSourceMapping{{HunterID: "edge", Interface: "left"}}}, "")
	require.ErrorContains(t, err, "processor_id")
}

func TestPublisherMediaSourceCapacityRepresentability(t *testing.T) {
	maximum := int(^uint(0)>>1) / int(unsafe.Sizeof(MediaSourceMapping{}))
	for _, count := range []int{0, 1, maximum} {
		require.NoError(t, ValidateMediaSourceCapacity(count))
	}
	for _, count := range []int{-1, maximum + 1, int(^uint(0) >> 1)} {
		require.ErrorContains(t, ValidateMediaSourceCapacity(count), "allocation size")
	}
}

func TestPublisherMediaRulesConstructorOwnsValidSources(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	config := Config{ProcessorID: "publisher", ListenAddr: "127.0.0.1:0",
		FilterFile: filepath.Join(t.TempDir(), "filters", "managed.yaml"),
		MediaRules: MediaRulesConfig{Settings: mediarules.Settings{Enabled: true},
			Sources: []MediaSourceMapping{{HunterID: "*", Interface: "left"}}}}
	p, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
	require.NotNil(t, p.mediaControl)
	require.Equal(t, "publisher", p.config.MediaRules.ProcessorID)
	require.True(t, p.config.MediaRules.Enabled)
	config.MediaRules.Sources[0].Interface = "caller-mutated"
	require.Equal(t, "left", p.config.MediaRules.Sources[0].Interface)
}
