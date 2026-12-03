//go:build cli || all

package show

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEffectiveVoIPEventSelectionAuthority(t *testing.T) {
	const restriction = "ordinary matched signalling and local media selection"
	const shared = "filter_policy: {mode: shared, domain: PRIVATE-domain, authority: PRIVATE-owner, trusted_cert: PRIVATE-cert, state_file: PRIVATE-state}"
	const li = "filter_policy: {mode: shared, owner: li, domain: PRIVATE-domain, authority: PRIVATE-owner, trusted_cert: PRIVATE-cert, state_file: PRIVATE-state, storage_protection: encrypted, storage_keys: {active: {id: test, file: PRIVATE-key}}}"
	for _, tc := range []struct{ name, mode, udpOnly, policy, wantError string }{
		{"ordinary TCP", "events", "false", "", ""},
		{"ordinary shared TCP", "events", "false", shared, ""},
		{"all signalling TCP", "events", "false", "voip: {signalling_policy: all}", restriction},
		{"suppressed signalling TCP", "events", "false", "voip: {signalling_policy: none}", restriction},
		{"processor media TCP", "events", "false", "voip: {media_policy: processor}", restriction},
		{"processor rules TCP", "events", "false", "voip: {media_rules: {enabled: true, processor_id: PRIVATE-node}}", restriction},
		{"LI-owned TCP", "events", "false", li, restriction},
		{"UDP with all signalling", "events", "true", "voip: {signalling_policy: all}", ""},
		{"packet with all signalling", "packets", "false", "voip: {signalling_policy: all}", ""},
		{"malformed media", "events", "true", "voip: {media_policy: PRIVATE-value}", "media_policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolatedShowConfig(t)
			viper.AutomaticEnv()
			t.Setenv("HUNTER.VOIP.SIGNALLING_POLICY", "PRIVATE-unprefixed")
			t.Setenv("HUNTER.VOIP.MEDIA_POLICY", "PRIVATE-unprefixed")
			t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", tc.mode)
			t.Setenv("LIPPYCAT_HUNTER_VOIP_UDP_ONLY", tc.udpOnly)
			if tc.policy != "" {
				loadShowConfig(t, tc.policy+"\n")
			}
			for _, input := range []string{"live", "offline"} {
				out, stderr, err := executeShowConfig(t, "--effective", "--protocol", "voip", "--source", input)
				if tc.wantError != "" {
					require.ErrorContains(t, err, tc.wantError)
					require.NotContains(t, err.Error(), "PRIVATE")
					require.Empty(t, out)
				} else {
					require.NoError(t, err)
					require.Contains(t, out, "hunter.voip.udp_only")
				}
				require.NotContains(t, out+stderr, "PRIVATE")
			}
		})
	}
}
