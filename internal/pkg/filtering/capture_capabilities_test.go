package filtering

import (
	"github.com/endorses/lippycat/api/gen/management"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCaptureCatalogIntersectsImplementedProfileAndIngressCapabilities(t *testing.T) {
	radius := []string{"radius_username", "radius_mac", "radius_attribute", "radius_compound"}
	for _, tt := range []struct {
		name                  string
		requested             []string
		voip, radius, matcher bool
		want                  []string
	}{
		{name: "generic compatibility", matcher: true, want: []string{"bpf", "ip_address"}},
		{name: "VoIP compatibility", voip: true, matcher: true, want: []string{"bpf", "ip_address", "sip_user", "phone_number", "sip_uri"}},
		{name: "normal observation ingress", radius: true, matcher: true, want: append([]string{"bpf", "ip_address"}, radius...)},
		{name: "uncompiled HTTP claims", requested: []string{"bpf", "ip_address", "http_host", "http_path", "http_url"}, matcher: true, want: []string{"bpf", "ip_address"}},
		{name: "uncompiled VoIP claims", requested: []string{"bpf", "sip_user", "call_id", "codec", "sip_uri"}, matcher: true, want: []string{"bpf", "sip_user", "sip_uri"}},
		{name: "RADIUS requires observation ingress", requested: append([]string{"bpf", "ip_address"}, radius...), matcher: true, want: []string{"bpf", "ip_address"}},
		{name: "no installed matcher", requested: []string{"bpf", "ip_address", "dns_domain"}, want: []string{"bpf"}},
		{name: "RADIUS also requires matcher", requested: radius, radius: true, want: []string{}},
		{name: "explicit empty preserves empty", requested: []string{}, matcher: true, want: []string{}},
		{name: "explicit empty does not inherit RADIUS", requested: []string{}, radius: true, matcher: true, want: []string{}},
		{name: "unsupported-only never restores defaults", requested: []string{"call_id", "codec", "http_host"}, voip: true, matcher: true, want: []string{}},
		{name: "deduplicate and normalize", requested: []string{"FILTER_BPF", "bpf", "FILTER_IP_ADDRESS", "ip_address"}, matcher: true, want: []string{"bpf", "ip_address"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := CaptureFilterCatalog(tt.requested, tt.voip, tt.radius, tt.matcher)
			require.Equal(t, tt.want, got)
			require.NotNil(t, got)
			require.Equal(t, got, CaptureFilterCatalog(got, tt.voip, tt.radius, tt.matcher), "catalog must survive reconnect normalization unchanged")
			if len(got) > 0 && len(tt.requested) > 0 {
				got[0] = "mutated"
				require.NotEqual(t, "mutated", tt.requested[0])
			}
		})
	}
}

func TestCaptureCatalogHTTPRequiresExplicitConcreteSelector(t *testing.T) {
	for _, tc := range []struct {
		name          string
		requested     []string
		http, matcher bool
		want          []string
	}{
		{"concrete alias normalization", []string{"bpf", "http_path", "http_url", "FILTER_HTTP_HOST", "http_host"}, true, true, []string{"bpf", "http_url", "http_host"}},
		{"generic remains unsupported", []string{"bpf", "http_host", "http_path"}, false, true, []string{"bpf"}},
		{"concrete requires matcher", []string{"bpf", "http_host", "http_url"}, true, false, []string{"bpf"}},
		{"unrequested not added", nil, true, true, []string{"bpf", "ip_address"}},
		{"explicit empty", []string{}, true, true, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := CaptureFilterCatalogWithHTTP(tc.requested, false, false, tc.matcher, tc.http)
			require.Equal(t, tc.want, got)
			require.Equal(t, got, CaptureFilterCatalogWithHTTP(got, false, false, tc.matcher, tc.http), "registration/reconnect preserves catalog")
			if len(got) > 0 && len(tc.requested) > 0 {
				got[0] = "mutated"
				require.NotEqual(t, "mutated", tc.requested[0])
			}
		})
	}
	require.False(t, SupportsCaptureFilterType(management.FilterType_FILTER_HTTP_HOST))
	require.False(t, SupportsCaptureFilterType(management.FilterType_FILTER_HTTP_URL))
}
