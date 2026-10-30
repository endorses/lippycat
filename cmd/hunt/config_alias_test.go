//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestSelectedFileAliasesReachHunterTransportAndAnalysis(t *testing.T) {
	previousViper := *viper.GetViper()
	viper.Reset()
	previousFlags := eventPolicyFlags
	eventPolicyFlags = pflag.NewFlagSet("alias-consumers", pflag.ContinueOnError)
	t.Cleanup(func() {
		eventPolicyFlags = previousFlags
		*viper.GetViper() = previousViper
	})
	t.Setenv("LIPPYCAT_HUNTER_NO_FILTER_POLICY", "deny")
	path := filepath.Join(t.TempDir(), "aliases.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
events:
  delivery_profile: memory_only
  inventory:
    enabled: false
voip:
  signalling_policy: all
packets:
  delivery_profile: reliable
  destination_id: fixture-store
  trusted_cert: /fixture/receipt.pem
  spool:
    dir: /fixture/raw
    protection: private
filter_policy:
  mode: shared
  domain: fixture-domain
  authority: fixture-authority
hunter:
  processor_addr: processor.example:55555
  hunter_id: fixture-edge
  events:
    spool:
      dir: /fixture/events
      max_bytes: 4567
    inventory:
      local_cidrs: [192.0.2.0/24]
  voip:
    media_policy: local
  packets:
    ack_scope: central
    spool:
      max_age: 3m
  filter_policy:
    trusted_cert: /fixture/policy.pem
    state_file: /fixture/policy.state
  http:
    marker: hunter-http
processor:
  filter_policy:
    mode: processor
http:
  marker: shared-http
`), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
	// The validated selected snapshot remains authoritative if the pathname is
	// replaced before the consumers construct their owned runtime settings.
	require.NoError(t, os.WriteFile(path, []byte("events: conflicting-replacement\n"), 0600))
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("voip", "udp"))
	require.NoError(t, err)
	require.Equal(t, "fixture-edge", config.HunterID)
	require.Equal(t, "processor.example:55555", config.ProcessorAddr)
	require.Equal(t, "memory_only", config.EventDeliveryProfile)
	require.Equal(t, "/fixture/events", config.EventSpoolDir)
	require.Equal(t, uint64(4567), config.EventSpoolMaxBytes)
	require.False(t, config.EventAnalysis.Inventory.Enabled)
	require.Equal(t, []string{"192.0.2.0/24"}, config.EventAnalysis.Inventory.LocalCIDRs)
	require.Equal(t, "all", config.VoIPSignallingPolicy)
	require.Equal(t, "local", config.VoIPMediaPolicy)
	require.Equal(t, "reliable", config.Packets.DeliveryProfile)
	require.Equal(t, "central", config.Packets.AckScope)
	require.Equal(t, "fixture-store", config.Packets.DestinationID)
	require.Equal(t, "/fixture/raw", config.Packets.Spool.Directory)
	require.Equal(t, 3*time.Minute, config.Packets.Spool.MaxAge)
	require.Equal(t, "shared", config.FilterPolicy.Mode)
	require.Equal(t, "fixture-domain", config.FilterPolicy.Domain)
	require.Equal(t, "fixture-authority", config.FilterPolicy.AuthorityID)
	require.Equal(t, "/fixture/policy.pem", config.FilterPolicy.TrustedCertFile)
	require.Equal(t, "/fixture/policy.state", config.FilterPolicy.StateFile)
	require.Equal(t, "processor", viper.GetString("processor.filter_policy.mode"))
	require.Equal(t, "shared-http", viper.GetString("http.marker"))
	require.Equal(t, "hunter-http", viper.GetString("hunter.http.marker"))
}
