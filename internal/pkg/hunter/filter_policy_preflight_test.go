//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
)

func hunterPolicyPreflightConfig(root string) Config {
	return Config{HunterID: "edge", ProcessorAddr: "receiver:55555",
		FilterPolicy:      filterpolicy.Config{Mode: "shared", Domain: "capture", AuthorityID: "authority", TrustedCertFile: "/not-opened/authority.pem", StateFile: filepath.Join(root, "policy", "state")},
		DiskBufferEnabled: true, DiskBufferDir: filepath.Join(root, "overflow"), EventSpoolDir: filepath.Join(root, "events")}
}

func TestHunterFilterPolicyPreflightBeforePreparationAndOwners(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, test := range []struct {
		name string
		edit func(*filterpolicy.Config)
		want string
	}{
		{"mode", func(c *filterpolicy.Config) { c.Mode = "invalid" }, "mode must be processor or shared"},
		{"processor mixed", func(c *filterpolicy.Config) {
			*c = filterpolicy.Config{Mode: "processor", SyncInterval: -time.Nanosecond}
		}, "shared filter policy settings require mode shared"},
		{"duration", func(c *filterpolicy.Config) { c.SyncInterval = -time.Nanosecond }, "sync_interval must be positive"},
		{"signing", func(c *filterpolicy.Config) { c.SigningKeyFile = "/not-opened/signing.key" }, "hunters cannot sign or replicate authority policy"},
		{"replicas", func(c *filterpolicy.Config) { c.Replicas = []failover.Endpoint{{Address: "replica:55555"}} }, "hunters cannot sign or replicate authority policy"},
		{"LI startup", func(c *filterpolicy.Config) {
			c.Owner, c.Startup, c.StorageProtection = "li", "cached", "encrypted"
			c.StorageKeys.Active = securestore.KeyRef{ID: "key", File: "/not-opened/storage.key"}
		}, "LI-owned capture requires startup wait for a fresh signed revision"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "uncreated")
			config := hunterPolicyPreflightConfig(root)
			test.edit(&config.FilterPolicy)
			providers, preparations := 0, 0
			config.CaptureInterfaces = func() []pcaptypes.PcapInterface { providers++; return nil }
			h, err := New(config)
			require.Nil(t, h)
			require.ErrorContains(t, err, test.want)
			err = RunConfigured(t.Context(), config, Preparation{
				BeforeNew: func(context.Context, context.Context, *Config) (func() error, error) {
					preparations++
					return nil, errors.New("invalid config reached preparation")
				},
			})
			require.ErrorContains(t, err, test.want)
			require.Zero(t, preparations)
			require.Zero(t, providers)
			require.NoDirExists(t, root)

			// The runtime entry point keeps the same checks, even for an
			// embedding that constructs the filtering manager independently.
			manager := filtering.New(config.HunterID, nil, nil)
			require.ErrorContains(t, manager.InitializeSharedPolicy(config.FilterPolicy, nil), test.want)
			require.NoError(t, manager.CloseSharedPolicy())
		})
	}
}

func TestHunterFilterPolicyPreflightLeavesExistingSpoolOwnerUntouched(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	root := t.TempDir()
	config := packetAccessPreflightConfig(t, root)
	config.FilterPolicy.SyncInterval = -time.Nanosecond
	spoolConfig, err := config.Packets.SpoolConfig(config.HunterID)
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	stored, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained custody")}}})
	require.NoError(t, err)
	require.True(t, stored.Committed)
	before := spool.Status()
	// Elapsed observation age advances while the exclusive owner stays held;
	// it is not a custody transition or a persisted checkpoint field.
	before.OldestAge = 0
	checkpointPath := filepath.Join(spoolConfig.Directory, "state.packetspool")
	checkpoint, err := os.ReadFile(checkpointPath)
	require.NoError(t, err)
	for _, configured := range []bool{false, true} {
		var err error
		if configured {
			err = RunConfigured(t.Context(), config, Preparation{BeforeNew: func(context.Context, context.Context, *Config) (func() error, error) {
				t.Error("invalid filter policy reached preconstruction")
				return nil, nil
			}})
		} else {
			var h *Hunter
			h, err = New(config)
			require.Nil(t, h)
		}
		require.ErrorContains(t, err, "sync_interval must be positive")
		require.NotErrorIs(t, err, securestore.ErrLocked, "policy validation must precede the recovery spool lock attempt")
		afterStatus := spool.Status()
		afterStatus.OldestAge = 0
		require.Equal(t, before, afterStatus)
		require.NoError(t, spool.CheckIdentity(before.Identity))
		after, err := os.ReadFile(checkpointPath)
		require.NoError(t, err)
		require.Equal(t, checkpoint, after)
	}
	require.NoFileExists(t, config.FilterPolicy.StateFile)
}

func TestHunterFilterPolicyNormalizedBeforePreparation(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, test := range []string{"omitted", "shared", "LI"} {
		t.Run(test, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "uncreated")
			config := hunterPolicyPreflightConfig(root)
			switch test {
			case "omitted":
				config.FilterPolicy = filterpolicy.Config{}
			case "shared":
				config.FilterPolicy.Mode = " SHARED "
			case "LI":
				config.FilterPolicy.Owner, config.FilterPolicy.StorageProtection = "li", "encrypted"
				config.FilterPolicy.StorageKeys.Active = securestore.KeyRef{ID: "key", File: "/not-opened/key"}
			}
			want, err := filterpolicy.NormalizeHunter(config.FilterPolicy)
			require.NoError(t, err)
			sentinel := errors.New("stop before resourceful construction")
			calls, cleanups := 0, 0
			err = RunConfigured(t.Context(), config, Preparation{BeforeNew: func(_ context.Context, _ context.Context, candidate *Config) (func() error, error) {
				calls++
				require.Equal(t, want, candidate.FilterPolicy)
				return func() error { cleanups++; return nil }, sentinel
			}})
			require.ErrorIs(t, err, sentinel)
			require.Equal(t, 1, calls)
			require.Equal(t, 1, cleanups)
			require.NoDirExists(t, root)
		})
	}
}

func TestHunterFilterPolicyPreflightPreservesSourceAndSecurityPriority(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, edit := range []func(*Config){
		func(c *Config) { c.OfflineFiles = []string{""} },
		func(c *Config) { c.APIKey = "requires-tls" },
	} {
		config := Config{HunterID: "edge", ProcessorAddr: "receiver:55555"}
		edit(&config)
		_, _, original := normalizeHunterConstruction(config)
		require.Error(t, original)
		config.FilterPolicy.Mode = "invalid"
		_, _, err := normalizeHunterConstruction(config)
		require.EqualError(t, err, original.Error())
	}
}
