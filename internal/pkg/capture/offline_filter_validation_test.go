package capture

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineFilterValidationUsesHeadersAndNativeLinkTypes(t *testing.T) {
	for _, link := range []layers.LinkType{layers.LinkTypeEthernet, layers.LinkTypeRaw, layers.LinkTypeLoop, layers.LinkTypeLinuxSLL2} {
		for _, ng := range []bool{false, true} {
			for _, compressed := range []bool{false, true} {
				path := filepath.Join(t.TempDir(), "capture")
				require.NoError(t, os.WriteFile(path, provenanceCapture(t, link, [][]byte{make([]byte, 60)}, ng, compressed), 0600))
				require.NoError(t, ValidateOfflineSourceFilters(t.Context(), []string{path}, "udp", CaptureOptions{}))
				require.Error(t, ValidateOfflineSourceFilters(t.Context(), []string{path}, "wlan type mgt", CaptureOptions{}))
				err := ValidateOfflineSourceFilters(t.Context(), []string{path}, "udp and SECRET_SELECTOR (", CaptureOptions{})
				require.Error(t, err)
				require.NotContains(t, err.Error(), "SECRET_SELECTOR")
			}
		}
	}
}

func TestOfflineFilterValidationDoesNotObserveActivateOrConsume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.pcap")
	require.NoError(t, os.WriteFile(path, provenanceCapture(t, layers.LinkTypeEthernet, [][]byte{make([]byte, 60)}, false, false), 0600))
	observed, activated, failures := 0, 0, 0
	options := CaptureOptions{OnOriginalRecord: func() { observed++ }, OnCaptureActivation: func(string) error { activated++; return nil }, OnRuntimeError: func(error) { failures++ }}
	ctx := context.WithValue(t.Context(), offlineRuntimeErrorKey{}, func(error) { failures++ })
	require.NoError(t, ValidateOfflineSourceFilters(ctx, []string{path}, "udp", options))
	require.Error(t, ValidateOfflineSourceFilters(ctx, []string{path}, "udp and (", options))
	bad := filepath.Join(t.TempDir(), "bad.pcap")
	require.NoError(t, os.WriteFile(bad, []byte("bad"), 0600))
	require.Error(t, ValidateOfflineSourceFilters(ctx, []string{bad}, "udp", options))
	require.Zero(t, observed)
	require.Zero(t, activated)
	require.Zero(t, failures)
	cursor, err := newOfflineCursor(t.Context(), offlineTestDevices(t, path)[0], "", 0)
	require.NoError(t, err)
	defer func() { require.NoError(t, cursor.Close()) }()
	packet, err := cursor.Next(t.Context())
	require.NoError(t, err)
	require.Zero(t, packet.SourceSequence, "validation must not consume the subsequent execution cursor")
}

func TestOfflineFilterValidationPreservesSourceAndCancellationCauses(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.pcap")
	require.ErrorIs(t, ValidateOfflineSourceFilters(t.Context(), []string{missing}, "udp", CaptureOptions{}), os.ErrNotExist)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, ValidateOfflineSourceFilters(ctx, []string{missing}, "udp", CaptureOptions{}), context.Canceled)
}
