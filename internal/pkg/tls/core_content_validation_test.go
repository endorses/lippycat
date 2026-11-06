//go:build cli || all

package tls

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTLSNativeConfiguredPatternFailsBeforeCaptureAndOutput(t *testing.T) {
	previousPattern, previousOutput := viper.Get("tls.ja3"), viper.Get("tls.write_file")
	t.Cleanup(func() { viper.Set("tls.ja3", previousPattern); viper.Set("tls.write_file", previousOutput) })
	output := filepath.Join(t.TempDir(), "must-not-create.pcap")
	viper.Set("tls.ja3", "private-invalid-fingerprint")
	viper.Set("tls.write_file", output)
	err := StartOfflineTLSSnifferWithReplay(t.Context(), []string{filepath.Join(t.TempDir(), "must-not-open.pcap")}, "", capture.OfflineReplayOptions{})
	require.ErrorContains(t, err, "TLS JA3 selector")
	require.NotContains(t, err.Error(), "private")
	require.NoFileExists(t, output)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = consumeTLSPass(ctx, nil, pipeline.SourcePCAPReplay)
	require.ErrorContains(t, err, "TLS JA3 selector")
}
