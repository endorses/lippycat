//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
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
