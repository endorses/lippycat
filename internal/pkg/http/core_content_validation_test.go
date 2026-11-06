//go:build cli || all

package http

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHTTPNativeConfiguredPatternFailsBeforeCaptureAndOutput(t *testing.T) {
	previousPattern, previousOutput := viper.Get("http.host_pattern"), viper.Get("http.write_file")
	t.Cleanup(func() { viper.Set("http.host_pattern", previousPattern); viper.Set("http.write_file", previousOutput) })
	output := filepath.Join(t.TempDir(), "must-not-create.pcap")
	viper.Set("http.host_pattern", "https://private.test")
	viper.Set("http.write_file", output)
	err := StartOfflineHTTPSnifferWithReplay(t.Context(), []string{filepath.Join(t.TempDir(), "must-not-open.pcap")}, "", capture.OfflineReplayOptions{})
	require.ErrorContains(t, err, "HTTP host selector")
	require.NotContains(t, err.Error(), "private")
	require.NoFileExists(t, output)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = consumeHTTPPass(ctx, nil, pipeline.SourcePCAPReplay)
	require.ErrorContains(t, err, "HTTP host selector")
}
