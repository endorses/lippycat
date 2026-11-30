//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterAnalysisBooleansAllProfilesRejectBeforeDebug(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		for _, key := range []string{"logs.include_http_headers", "dns.detect_tunneling"} {
			for _, raw := range []any{nil, "SECRET-invalid", 2, 1.5, []any{true}} {
				t.Run(protocol+"/"+key+"/"+fmt.Sprintf("%T", raw), func(t *testing.T) {
					for _, env := range []string{"LIPPYCAT_LOGS_INCLUDE_HTTP_HEADERS", "LIPPYCAT_DNS_DETECT_TUNNELING"} {
						t.Setenv(env, "")
						require.NoError(t, os.Unsetenv(env))
					}
					f := newHunterPreflightFixture(t, protocol)
					setHunterPreflightLeaf(f.settings, key, raw)
					setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
					f.load(t)
					f.command.SetArgs(nil)
					err := f.command.Execute()
					require.ErrorContains(t, err, key)
					require.NotContains(t, err.Error(), "SECRET")
					require.Zero(t, f.runtimeEntered)
					f.assertNoStores(t)
				})
			}
		}
	}
}

func TestHunterDNSHookFallbackRejectsBeforeDebug(t *testing.T) {
	for _, protocol := range []string{"generic", "dns"} {
		t.Run(protocol, func(t *testing.T) {
			t.Setenv(hunterDNSTunnelingSetting.Environment, "")
			require.NoError(t, os.Unsetenv(hunterDNSTunnelingSetting.Environment))
			f := newHunterPreflightFixture(t, protocol)
			setHunterPreflightLeaf(f.settings, "processor.tunneling_command", []any{"PRIVATE-hook"})
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "PRIVATE-invalid-debug-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.ErrorContains(t, err, "processor.tunneling_command")
			require.NotContains(t, err.Error(), "PRIVATE")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterAnalysisBooleanAllProfilesOwnedProjectionAndPrecedence(t *testing.T) {
	for _, protocol := range []string{"generic", "voip", "dns", "http", "tls", "email", "radius"} {
		t.Run(protocol, func(t *testing.T) {
			f := newHunterPreflightFixture(t, protocol)
			setHunterPreflightLeaf(f.settings, "logs.include_http_headers", true)
			setHunterPreflightLeaf(f.settings, "dns.detect_tunneling", "SECRET-invalid")
			setHunterPreflightLeaf(f.settings, "events.dns.notices", false)
			f.load(t)
			t.Setenv("LIPPYCAT_LOGS_INCLUDE_HTTP_HEADERS", "FaLsE")
			f.command.SetArgs(nil)
			require.NoError(t, f.command.Execute())
			require.False(t, f.effective.IncludeHTTPHeaders)
			require.False(t, f.effective.EventAnalysis.EffectiveDNS().DetectTunneling)
			viper.Set("logs.include_http_headers", true)
			require.False(t, f.effective.IncludeHTTPHeaders, "an owned candidate is independent of later global changes")
			f.assertNoStores(t)
		})
	}
}
