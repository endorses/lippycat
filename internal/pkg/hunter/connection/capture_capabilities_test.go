//go:build hunter || all

package connection

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRegistrationAdvertisesOnlyConcreteCaptureCapabilities(t *testing.T) {
	for _, tt := range []struct {
		name               string
		kinds              []string
		voip, radius, http bool
		want               []string
	}{
		{name: "concrete HTTP aliases survive registration", kinds: []string{"bpf", "http_host", "http_path", "http_url"}, http: true, want: []string{"bpf", "http_host", "http_url"}},
		{name: "generic HTTP claims remain stripped", kinds: []string{"bpf", "http_host", "http_url"}, want: []string{"bpf"}},
		{name: "concrete explicit empty stays empty", kinds: []string{}, http: true, want: []string{}},
		{name: "legacy VoIP profile", voip: true, want: []string{"bpf", "ip_address", "sip_user", "phone_number", "sip_uri"}},
		{name: "unsupported only stays empty", kinds: []string{"http_host", "http_path", "call_id", "codec"}, voip: true, want: []string{}},
		{name: "explicit empty stays empty", kinds: []string{}, voip: true, want: []string{}},
		{name: "profile and radius ingress dedup", kinds: []string{"bpf", "ip_address", "radius_username"}, radius: true, want: []string{"bpf", "ip_address", "radius_username", "radius_mac", "radius_attribute", "radius_compound"}},
		{name: "radius unavailable", kinds: []string{"bpf", "radius_username", "radius_mac"}, want: []string{"bpf"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, client := newLegacyProcessorManager("packets", false)
			m.config.SupportedFilterTypes = tt.kinds
			m.config.VoIPMode = tt.voip
			m.config.RADIUSIngress = tt.radius
			m.config.HTTPSelection = tt.http
			require.NoError(t, m.register())
			require.Equal(t, tt.want, client.request.Capabilities.FilterTypes)
			if tt.radius {
				require.Equal(t, uint32(1), client.request.Capabilities.RadiusFilterVersion)
			} else {
				require.Zero(t, client.request.Capabilities.RadiusFilterVersion)
			}
		})
	}
}
