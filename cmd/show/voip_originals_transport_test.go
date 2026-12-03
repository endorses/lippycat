//go:build cli || all

package show

import (
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEffectiveVoIPOriginalsTransport(t *testing.T) {
	for _, tc := range []struct {
		name, protocol, source, profile, setting, transport, wantError string
	}{
		{"unverified live fragment stream", "voip", "live", "best_effort", "preserve_fragment_originals", "insecure", "hunter.voip.preserve_fragment_originals: live fragment originals require verified mutual TLS"},
		{"unverified live TCP stream", "voip", "live", "best_effort", "preserve_tcp_originals", "skip_verify", "hunter.voip.preserve_tcp_originals: preserve-tcp-originals requires verified mutual TLS"},
		{"unverified live fragmented TCP stream", "voip", "live", "best_effort", "preserve_fragmented_tcp_originals", "insecure", "hunter.voip.preserve_fragmented_tcp_originals: preserve-tcp-originals requires verified mutual TLS"},
		{"unverified finite stream", "voip", "offline", "best_effort", "preserve_fragment_originals", "skip_verify", "best-effort file replay requires verified mutual TLS"},
		{"unverified reliable live stream", "voip", "live", "reliable", "preserve_fragment_originals", "insecure", "reliable raw packets require verified mutual TLS"},
		{"unverified reliable replay", "voip", "offline", "reliable", "preserve_fragment_originals", "insecure", "reliable raw packets require verified mutual TLS"},
		{"verified live stream", "voip", "live", "best_effort", "preserve_fragment_originals", "verified", ""},
		{"verified finite stream", "voip", "offline", "best_effort", "preserve_fragment_originals", "verified", ""},
		{"verified reliable live stream", "voip", "live", "reliable", "preserve_fragment_originals", "verified", ""},
		{"verified reliable replay", "voip", "offline", "reliable", "preserve_fragment_originals", "verified", ""},
		{"other protocol", "radius", "live", "best_effort", "preserve_fragment_originals", "insecure", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			// Credential locations are startup inputs. Local reporting must
			// neither read their contents nor disclose the selected paths.
			loadShowConfig(t, "hunter:\n  tls:\n    ca_file: /PRIVATE-ca\n    cert_file: /PRIVATE-cert\n    key_file: /PRIVATE-key\n  voip:\n    "+tc.setting+": true\n")
			t.Setenv("LIPPYCAT_HUNTER_PACKETS_DELIVERY_PROFILE", tc.profile)
			switch tc.transport {
			case "insecure":
				t.Setenv("LIPPYCAT_HUNTER_INSECURE", "true")
			case "skip_verify":
				t.Setenv("LIPPYCAT_HUNTER_TLS_SKIP_VERIFY", "true")
			}
			out, stderr, err := executeShowConfig(t, "--effective", "--protocol", tc.protocol, "--source", tc.source)
			require.NotContains(t, out+stderr, "PRIVATE")
			if tc.wantError != "" {
				require.EqualError(t, err, tc.wantError)
				require.Empty(t, out)
				return
			}
			require.NoError(t, err)
			_, rows := decodeShowResources(t, out)
			row := rows["hunter.voip."+tc.setting]
			require.Equal(t, true, row["requested"])
			if tc.protocol == "voip" {
				require.Equal(t, "active", row["status"])
				require.Equal(t, true, row["effective"])
			} else {
				require.Equal(t, "unsupported", row["status"])
				require.Nil(t, row["effective"])
			}
		})
	}
}

func TestEffectiveVoIPDisabledOriginalsWithPlaintext(t *testing.T) {
	for _, setting := range []string{"preserve_fragment_originals", "preserve_tcp_originals"} {
		t.Run(setting, func(t *testing.T) {
			isolatedShowConfig(t)
			viper.AutomaticEnv()
			key := "hunter.voip." + setting
			t.Setenv(strings.ToUpper(key), "true")
			out, _, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", "live")
			require.NoError(t, err)
			_, rows := decodeShowResources(t, out)
			row := rows[key]
			require.Equal(t, "default", row["source"])
			require.Equal(t, false, row["requested"])
			require.Equal(t, false, row["effective"])

			loadShowConfig(t, "hunter:\n  voip:\n    "+setting+": true\n")
			t.Setenv("LIPPYCAT_HUNTER_VOIP_"+strings.ToUpper(setting), "false")
			t.Setenv("LIPPYCAT_HUNTER_INSECURE", "true")
			out, _, err = executeShowConfig(t, "--effective", "--protocol", "voip", "--source", "live")
			require.NoError(t, err)
			_, rows = decodeShowResources(t, out)
			row = rows[key]
			require.Equal(t, "environment", row["source"])
			require.Equal(t, false, row["requested"])
			require.Equal(t, "inactive", row["status"])
			require.Nil(t, row["effective"])
		})
	}
}
