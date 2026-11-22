//go:build hunter || all

package hunter

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func TestHunterPacketProfileRejectsBeforePreparationAndStores(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, tc := range []struct {
		name, want string
		edit       func(*packetforwarding.Config)
	}{
		{"protection", "protection", func(c *packetforwarding.Config) { c.Spool.Protection = "invalid" }},
		{"private legacy key", "forbids encryption", func(c *packetforwarding.Config) {
			c.Spool.Protection = "private"
			c.Spool.Keys = securestore.KeyConfig{LegacyID: "legacy"}
		}},
		{"invalid later key", "key ID", func(c *packetforwarding.Config) {
			c.Spool.Keys.Prior = []securestore.KeyRef{{ID: "invalid/key", File: "/unopened/prior"}}
		}},
		{"unconfigured legacy", "legacy key ID", func(c *packetforwarding.Config) { c.Spool.Keys.LegacyID = "absent" }},
		{"best effort key", "require reliable", func(c *packetforwarding.Config) {
			*c = packetforwarding.Config{Spool: packetforwarding.SpoolConfig{Keys: securestore.KeyConfig{LegacyID: "legacy"}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "uncreated")
			config := packetAccessPreflightConfig(t, root)
			config.Packets.Spool.Protection = "encrypted"
			config.Packets.Spool.Keys.Active = securestore.KeyRef{ID: "active", File: filepath.Join(root, "key")}
			tc.edit(&config.Packets)
			h, err := New(config)
			require.Nil(t, h)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), "read encryption key")
			prepared := 0
			err = RunConfigured(t.Context(), config, Preparation{BeforeNew: func(context.Context, context.Context, *Config) (func() error, error) {
				prepared++
				return nil, nil
			}})
			require.ErrorContains(t, err, tc.want)
			require.Zero(t, prepared)
			require.NoDirExists(t, root)
		})
	}
}
