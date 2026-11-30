//go:build all

package hunt

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestReliableHTTPConstructorHonorsClearedKeylog(t *testing.T) {
	for _, setting := range hunterHTTPKeylogSettings {
		t.Run(setting.Flag, func(t *testing.T) {
			v, command := hunterHTTPModeFixture(t)
			_, flags := hunterCommonFixture(t)
			previous, previousFlags := *viper.GetViper(), eventPolicyFlags
			t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
			*viper.GetViper(), eventPolicyFlags = *v, flags
			v = viper.GetViper()
			root := t.TempDir()
			cert, key := voipReplayCertificate(t, root, "edge")
			loadEventSpoolAgeYAML(t, v, fmt.Sprintf(`hunter:
  id: edge
  processor_addr: receiver:55555
  disk_buffer:
    enabled: false
  http:
    %s: /private-lower-layer
  tls:
    ca_file: %s
    cert_file: %s
    key_file: %s
  packets:
    delivery_profile: reliable
    destination_id: receiver
    trusted_cert: %s
    spool:
      dir: %s
      protection: private
`, strings.TrimPrefix(setting.Key, "hunter.http."), cert, cert, key, cert, filepath.Join(root, "packets")))
			t.Setenv(setting.Environment, "")
			httpConfig, err := resolveHunterHTTPConfig(v, command.Flags())
			require.NoError(t, err)
			spec := protocolHunterConfigSpec("http", "")
			spec.httpFlags = command.Flags()
			cfg, err := buildHunterConfigChecked(spec)
			require.NoError(t, err)
			require.NoError(t, httpConfig.applyForwardingConfig(&cfg))
			spool, err := cfg.Packets.SpoolConfig(cfg.HunterID)
			require.NoError(t, err)
			require.NoError(t, packetspool.Initialize(spool))

			owner, err := hunter.New(cfg)
			require.NoError(t, err)
			require.NoError(t, owner.Close())

			// A generic reliable hunter has no HTTP flags. A request from
			// the canonical environment still selects the unsupported mode.
			t.Setenv(setting.Environment, "/private-environment")
			generic, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
			require.NoError(t, err)
			generic.Packets.Spool.Directory = filepath.Join(root, "uninitialized")
			owner, err = hunter.New(generic)
			require.Nil(t, owner)
			require.ErrorContains(t, err, "reliable raw packets do not support HTTP TLS keylog capture")
			require.NotContains(t, err.Error(), "private-environment")
			require.NoDirExists(t, generic.Packets.Spool.Directory)
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(HuntCmd, nil), "reliable raw packets do not support HTTP TLS keylog capture")

			// The dedicated flag clears both lower layers. Mutating the file
			// setting after resolution cannot change the command's decision.
			require.NoError(t, command.Flags().Set(setting.Flag, ""))
			cfg, err = buildHunterConfigChecked(spec)
			require.NoError(t, err)
			require.NoError(t, httpConfig.applyForwardingConfig(&cfg))
			v.Set(setting.Key, "/private-after-resolution")
			owner, err = hunter.New(cfg)
			require.NoError(t, err)
			require.NoError(t, owner.Close())

			// The shared HTTP decryption controls are independently active.
			for key, value := range map[string]any{"http.tls_keylog": "/private-shared", "http.tls_decryption_enabled": true} {
				v.Set(key, value)
				owner, err = hunter.New(cfg)
				require.Nil(t, owner)
				require.ErrorContains(t, err, "reliable raw packets do not support HTTP TLS keylog capture")
				require.NotContains(t, err.Error(), "private-shared")
				v.Set(key, nil)
			}
		})
	}
}
