//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/stretchr/testify/require"
)

func TestDNSNativeCaptureCatalogPreservesInstalledCompletedSelectors(t *testing.T) {
	requested := []string{"bpf", "ip_address", "dns_domain"}
	h := catalogHunter(t, Config{SupportedFilterTypes: requested}, true)
	rule := dnsNativeRule("domain", "selected.test")
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
	native, err := dnscapture.NewPacketProcessor(context.Background(), h, dnscapture.PacketProcessorConfig{Ports: []uint16{18053}, MaxBytes: 64 << 20, MaxSessions: 3, MaxAge: 30 * time.Second})
	require.NoError(t, err)
	t.Cleanup(native.Close)
	h.SetPacketProcessor(native)
	radius, err := h.finalizeFilterCapabilities()
	require.NoError(t, err)
	require.False(t, radius)
	require.Equal(t, requested, h.config.SupportedFilterTypes)
	require.Equal(t, []*management.Filter{rule}, h.filterManager.GetFilters())
	require.Nil(t, h.captureManager.GetPacketBuffer())
}
