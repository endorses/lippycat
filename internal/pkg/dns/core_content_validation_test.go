//go:build cli || all

package dns

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestDNSNativeConfiguredPatternFailsBeforeCaptureAndOutput(t *testing.T) {
	previousPattern, previousOutput := viper.Get("dns.domain_pattern"), viper.Get("dns.write_file")
	t.Cleanup(func() { viper.Set("dns.domain_pattern", previousPattern); viper.Set("dns.write_file", previousOutput) })
	output := filepath.Join(t.TempDir(), "must-not-create.pcap")
	viper.Set("dns.domain_pattern", ".")
	viper.Set("dns.write_file", output)
	err := StartOfflineDNSSnifferWithReplay(t.Context(), []string{filepath.Join(t.TempDir(), "must-not-open.pcap")}, "", capture.OfflineReplayOptions{})
	require.ErrorContains(t, err, "DNS domain selector")
	require.NotContains(t, err.Error(), "private")
	require.NoFileExists(t, output)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = consumeDNSPass(ctx, nil, pipeline.SourcePCAPReplay)
	require.ErrorContains(t, err, "DNS domain selector")
}
