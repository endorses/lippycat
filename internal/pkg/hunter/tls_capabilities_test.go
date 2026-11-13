//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/stretchr/testify/require"
)

func TestTLSNativeCaptureCatalogPreservesInstalledCompletedSelectors(t *testing.T) {
	requested := []string{"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"}
	h := catalogHunter(t, Config{SupportedFilterTypes: requested}, true)
	rule := nativeTLSRule("sni", "selected.test")
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{rule}))
	native, err := tlscapture.NewPacketProcessor(context.Background(), h, tlscapture.PacketProcessorConfig{Ports: []uint16{18443}, MaxBytes: 64 << 20, MaxSessions: 3, MaxApplicationBytes: 1 << 20, MaxAge: 30 * time.Second})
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
