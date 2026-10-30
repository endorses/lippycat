//go:build hunter || all

package hunter

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type catalogPacketProcessor struct{}

func (catalogPacketProcessor) ProcessPacket(capture.PacketInfo) bool { return true }

type catalogApplicationReceiver struct {
	forwarding.ApplicationFilterReceiver
}

func (catalogApplicationReceiver) ProcessPacket(capture.PacketInfo) bool { return true }

func catalogHunter(t *testing.T, config Config, matcher bool) *Hunter {
	t.Helper()
	config.HunterID = "catalog-edge"
	config.ProcessorAddr = "processor:55555"
	h, err := New(config)
	require.NoError(t, err)
	if matcher {
		af, err := NewApplicationFilter(nil)
		require.NoError(t, err)
		t.Cleanup(af.Close)
		h.applicationFilter = af
	}
	return h
}

func TestRuntimeCatalogReflectsActualPacketPath(t *testing.T) {
	for _, tt := range []struct {
		name                                    string
		voip, matcher, custom, receiver, radius bool
		want                                    []string
	}{
		{name: "ordinary", matcher: true, radius: true, want: []string{"bpf", "ip_address", "radius_username", "radius_mac", "radius_attribute", "radius_compound"}},
		{name: "VoIP receiver", voip: true, matcher: true, custom: true, receiver: true, want: []string{"bpf", "ip_address", "sip_user", "phone_number", "sip_uri"}},
		{name: "opaque custom processor", matcher: true, custom: true, want: []string{"bpf"}},
		{name: "generic receiver lacks RADIUS ingress", matcher: true, custom: true, receiver: true, want: []string{"bpf", "ip_address"}},
		{name: "matcher unavailable", want: []string{"bpf"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := catalogHunter(t, Config{VoIPMode: tt.voip}, tt.matcher)
			if tt.custom {
				h.SetPacketProcessor(catalogPacketProcessor{})
				if tt.receiver {
					h.SetPacketProcessor(catalogApplicationReceiver{})
				}
			}
			radius, err := h.finalizeFilterCapabilities()
			require.NoError(t, err)
			require.Equal(t, tt.radius, radius)
			require.Equal(t, tt.want, h.config.SupportedFilterTypes)
			require.Nil(t, h.captureManager.GetPacketBuffer(), "catalog finalization must precede capture allocation")
		})
	}
}

func TestRuntimeCatalogRejectsInstalledUnsupportedPolicyBeforeCapture(t *testing.T) {
	h := catalogHunter(t, Config{}, true)
	radius := &management.Filter{Id: "radius", Enabled: true, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice", Revision: 1}
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{radius}))
	previous := append([]string(nil), h.config.SupportedFilterTypes...)
	h.SetPacketProcessor(catalogApplicationReceiver{})
	_, err := h.finalizeFilterCapabilities()
	require.ErrorContains(t, err, "unsupported by the capture path")
	require.Equal(t, previous, h.config.SupportedFilterTypes)
	require.Equal(t, []*management.Filter{radius}, h.filterManager.GetFilters())
	require.Nil(t, h.captureManager.GetPacketBuffer())
	require.Nil(t, h.connectionManager)
}

func TestConstructorCatalogOmitsUnimplementedHTTPAndVoIPClaims(t *testing.T) {
	requested := []string{"bpf", "ip_address", "http_host", "http_path", "call_id", "codec"}
	h := catalogHunter(t, Config{SupportedFilterTypes: requested}, false)
	require.Equal(t, []string{"bpf", "ip_address", "radius_username", "radius_mac", "radius_attribute", "radius_compound"}, h.config.SupportedFilterTypes)
	require.Equal(t, []string{"bpf", "ip_address", "http_host", "http_path", "call_id", "codec"}, requested)
	rule := &management.Filter{Id: "HTTP", Enabled: true, Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test"}
	require.Error(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
	require.Zero(t, h.filterManager.GetFilterCount())
}

type catalogTypedSelector struct{ types []string }

func (c catalogTypedSelector) ProcessPacket(capture.PacketInfo) bool { return false }
func (c catalogTypedSelector) SupportedCaptureFilterTypes() []string { return c.types }

func TestRuntimeCatalogTypedSelectorIntersectsRequestedConcreteFamilies(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		requested, provided, want []string
		matcher                   bool
	}{
		{"completed email and IP", []string{"bpf", "ip_address", "email_address", "email_subject"}, []string{"bpf", "ip_address", "email_address", "email_subject"}, []string{"bpf", "ip_address", "email_address", "email_subject"}, true},
		{"unrequested email unavailable", []string{"bpf", "ip_address"}, []string{"bpf", "ip_address", "email_address", "email_subject"}, []string{"bpf", "ip_address"}, true},
		{"defaults do not add email", nil, []string{"bpf", "ip_address", "email_subject"}, []string{"bpf", "ip_address"}, true},
		{"explicit empty remains empty", []string{}, []string{"bpf", "ip_address", "email_subject"}, []string{}, true},
		{"invalid and duplicate claims normalized", []string{"bpf", "email_subject", "ip_address"}, []string{"invalid", "FILTER_EMAIL_SUBJECT", "email_subject", "ip_address", "ip_address", "bpf", "http_host"}, []string{"bpf", "email_subject", "ip_address"}, true},
		{"custom selector cannot add RADIUS", []string{"bpf", "radius_username", "email_subject"}, []string{"bpf", "radius_username", "radius_mac", "radius_attribute", "radius_compound", "email_subject"}, []string{"bpf", "email_subject"}, true},
		{"missing shared matcher", []string{"bpf", "ip_address", "email_subject"}, []string{"bpf", "ip_address", "email_subject"}, []string{"bpf"}, false},
		{"nil claims are empty", []string{"bpf", "ip_address", "email_subject"}, nil, []string{}, true},
		{"empty claims are empty", []string{"bpf", "ip_address", "email_subject"}, []string{}, []string{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := catalogHunter(t, Config{SupportedFilterTypes: tc.requested}, tc.matcher)
			provider := catalogTypedSelector{types: tc.provided}
			h.SetPacketProcessor(provider)
			radius, err := h.finalizeFilterCapabilities()
			require.NoError(t, err)
			require.False(t, radius)
			require.Equal(t, tc.want, h.config.SupportedFilterTypes)
			require.Equal(t, tc.provided, provider.types)
			require.Nil(t, h.captureManager.GetPacketBuffer())
		})
	}
}

func TestRuntimeCatalogTypedSelectorRejectsUnsupportedInstalledAndPendingPolicies(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "installed", true: "pending"}[pending], func(t *testing.T) {
			h := catalogHunter(t, Config{SupportedFilterTypes: []string{"bpf", "email_subject", "ip_address"}}, true)
			subject := &management.Filter{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
			if pending {
				require.NoError(t, h.filterManager.SetInitialFilters(nil))
				h.filterManager.SetPolicyChangeCoordinator(h)
			}
			require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{subject}))
			previous := append([]string(nil), h.config.SupportedFilterTypes...)
			previousFilters := h.filterManager.GetFilters()
			h.SetPacketProcessor(catalogTypedSelector{types: []string{"bpf", "ip_address"}})
			_, err := h.finalizeFilterCapabilities()
			require.ErrorContains(t, err, "unsupported by the capture path")
			require.Equal(t, previous, h.config.SupportedFilterTypes)
			require.Equal(t, previousFilters, h.filterManager.GetFilters())
			require.Nil(t, h.captureManager.GetPacketBuffer())
			require.Nil(t, h.connectionManager)
		})
	}
}

func TestRuntimeCatalogActualEmailProcessorRetainsCompletedSelectors(t *testing.T) {
	requested := []string{"bpf", "ip_address", "email_address", "email_subject"}
	h := catalogHunter(t, Config{SupportedFilterTypes: requested}, true)
	rule := &management.Filter{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
	processor, err := email.NewEmailPacketProcessorChecked(context.Background(), h, nil, email.SMTPStreamFactoryConfig{})
	require.NoError(t, err)
	t.Cleanup(processor.Close)
	_, packetLocalReceiver := any(processor).(forwarding.ApplicationFilterReceiver)
	require.False(t, packetLocalReceiver, "completed SMTP matching must not depend on packet-local matcher callbacks")
	h.SetPacketProcessor(processor)
	radius, err := h.finalizeFilterCapabilities()
	require.NoError(t, err)
	require.False(t, radius)
	require.Equal(t, requested, h.config.SupportedFilterTypes)
	require.Equal(t, []*management.Filter{rule}, h.filterManager.GetFilters())
	require.Nil(t, h.captureManager.GetPacketBuffer())
}

type catalogLegacyEmailForwarder struct{}

func (catalogLegacyEmailForwarder) ForwardPacketWithMetadata(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType) error {
	return nil
}

func TestRuntimeCatalogLegacyEmailCannotAdvertiseRemoteSelectors(t *testing.T) {
	for _, mode := range []string{"nil forwarder", "legacy forwarder"} {
		t.Run(mode, func(t *testing.T) {
			for _, installed := range []bool{false, true} {
				t.Run(map[bool]string{false: "uninstalled", true: "installed subject"}[installed], func(t *testing.T) {
					requested := []string{"bpf", "ip_address", "email_address", "email_subject"}
					h := catalogHunter(t, Config{SupportedFilterTypes: requested}, true)
					rule := &management.Filter{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
					if installed {
						require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
					}
					var forwarder email.EmailPacketForwarder
					if mode == "legacy forwarder" {
						forwarder = catalogLegacyEmailForwarder{}
					}
					processor, err := email.NewEmailPacketProcessorChecked(context.Background(), forwarder, nil, email.SMTPStreamFactoryConfig{})
					require.NoError(t, err)
					t.Cleanup(processor.Close)
					require.False(t, processor.PreservesSelectionLifetimes())
					h.SetPacketProcessor(processor)
					previous := append([]string(nil), h.config.SupportedFilterTypes...)
					radius, err := h.finalizeFilterCapabilities()
					require.False(t, radius)
					if installed {
						require.ErrorContains(t, err, "unsupported by the capture path")
						require.Equal(t, previous, h.config.SupportedFilterTypes)
						require.Equal(t, []*management.Filter{rule}, h.filterManager.GetFilters())
					} else {
						require.NoError(t, err)
						require.Equal(t, []string{"bpf"}, h.config.SupportedFilterTypes)
					}
					require.Nil(t, h.captureManager.GetPacketBuffer())
					require.Nil(t, h.connectionManager)
				})
			}
		})
	}
}
