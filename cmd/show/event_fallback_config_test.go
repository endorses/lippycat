//go:build cli || all

package show

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestShowEffectiveEventPacketFallbackPermission(t *testing.T) {
	isolatedShowConfig(t)
	viper.AutomaticEnv()
	const key, environment = "hunter.events.fallback_to_packets", "LIPPYCAT_HUNTER_EVENTS_FALLBACK_TO_PACKETS"
	t.Setenv(environment, "")
	require.NoError(t, os.Unsetenv(environment))
	t.Setenv("HUNTER.EVENTS.FALLBACK_TO_PACKETS", "PRIVATE")
	t.Setenv("LIPPYCAT_HUNTER.EVENTS.FALLBACK_TO_PACKETS", "PRIVATE")
	t.Setenv("LIPPYCAT_TAP_EVENTS_FALLBACK_TO_PACKETS", "true")
	check := func(protocol, source string, requested bool, effective any, status, origin string) {
		t.Helper()
		out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
		require.NoError(t, err)
		_, rows := decodeShowResources(t, out)
		require.Equal(t, map[string]any{"key": key, "requested": requested, "effective": effective,
			"unit": "boolean", "requested_unit": "boolean", "scope": "event_negotiation_packet_fallback_permission",
			"status": status, "source": origin}, rows[key])
		require.NotContains(t, out, "PRIVATE")
	}
	refuses := func(protocol, source string) {
		t.Helper()
		out, _, err := executeShowConfig(t, "--effective", "--protocol", protocol, "--source", source)
		require.Error(t, err)
		require.Contains(t, strings.ToLower(err.Error()), "fallback")
		require.NotContains(t, err.Error(), "PRIVATE")
		require.Empty(t, out)
	}
	check("common", "live", false, nil, "inactive", "default")
	t.Setenv(environment, "true")
	refuses("common", "live")
	const unbound = "hunter:\n  forward_mode: events\n  events:\n    delivery_profile: memory-only\n"
	loadShowConfig(t, unbound+"    fallback_to_packets: false\n")
	check("common", "live", true, true, "active", "environment")
	check("radius", "live", true, true, "active", "environment")
	refuses("common", "offline")
	for _, protocol := range []string{"dns", "http", "tls", "voip"} {
		refuses(protocol, "live")
	}
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_PROTOCOL", "smtp")
	refuses("email", "live")
	require.NoError(t, os.Unsetenv(environment))
	check("common", "live", false, false, "active", "configuration")
	check("common", "offline", false, nil, "inapplicable", "configuration")
	for _, protocol := range []string{"dns", "http", "tls", "email", "voip"} {
		check(protocol, "live", false, nil, "inapplicable", "configuration")
	}
	t.Setenv(environment, "true")
	loadShowConfig(t, "hunter:\n  forward_mode: events\n  events:\n    delivery_profile: reliable\n")
	refuses("common", "live")
	t.Setenv(environment, "false")
	check("common", "live", false, nil, "inapplicable", "environment")
	pin := filepath.Join(t.TempDir(), "PRIVATE-certificate")
	loadShowConfig(t, unbound+"    destination_id: PRIVATE-receiver\n    trusted_cert: "+pin+"\n")
	check("common", "live", false, nil, "inapplicable", "environment")
	t.Setenv(environment, "true")
	refuses("common", "live")
	require.NoFileExists(t, pin)
	loadShowConfig(t, unbound+"    destination_access: blocked\n")
	refuses("common", "live")
	t.Setenv(environment, "PRIVATE")
	refuses("common", "live")
	require.NoError(t, os.Unsetenv(environment))
	for _, invalid := range []string{"0", "null", "[PRIVATE]", "{PRIVATE: true}"} {
		loadShowConfig(t, unbound+"    fallback_to_packets: "+invalid+"\n")
		refuses("common", "live")
	}
}
