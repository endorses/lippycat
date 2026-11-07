//go:build cli || all

package email

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestEmailNativeConfiguredPatternFailsBeforeCaptureAndOutput(t *testing.T) {
	previousPattern, previousOutput := viper.Get("email.sender_pattern"), viper.Get("email.write_file")
	t.Cleanup(func() {
		viper.Set("email.sender_pattern", previousPattern)
		viper.Set("email.write_file", previousOutput)
	})
	output := filepath.Join(t.TempDir(), "must-not-create.pcap")
	viper.Set("email.sender_pattern", "private\x00text")
	viper.Set("email.write_file", output)
	err := StartOfflineEmailSnifferWithReplay(t.Context(), []string{filepath.Join(t.TempDir(), "must-not-open.pcap")}, "", capture.OfflineReplayOptions{})
	require.ErrorContains(t, err, "email sender selector")
	require.NotContains(t, err.Error(), "private")
	require.NoFileExists(t, output)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = consumeEmailPass(ctx, nil, pipeline.SourcePCAPReplay)
	require.ErrorContains(t, err, "email sender selector")
}

func TestEmailInvalidBodyPolicyFailsBeforeCaptureAndOutput(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, value := range []any{1, "PRIVATE-invalid"} {
		viper.Reset()
		output := filepath.Join(t.TempDir(), "must-not-create.pcap")
		viper.Set("email.capture_body", value)
		viper.Set("email.write_file", output)
		err := StartOfflineEmailSnifferWithReplay(t.Context(), []string{filepath.Join(t.TempDir(), "must-not-open.pcap")}, "", capture.OfflineReplayOptions{})
		require.ErrorContains(t, err, "email.capture_body")
		require.NotContains(t, err.Error(), "PRIVATE")
		require.NoFileExists(t, output)
	}
}
