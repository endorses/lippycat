//go:build cli || all

package email

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestReaderLimitsFailBeforeOutputOrInput(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	output := filepath.Join(t.TempDir(), "must-not-exist.pcap")
	viper.Set("email.write_file", output)
	viper.Set("email.reader.max_bytes", -1)
	err := StartOfflineEmailSnifferWithReplay(context.Background(), []string{"must-not-open.pcap"}, "", capture.OfflineReplayOptions{Count: 1})
	require.ErrorContains(t, err, "email.reader.max_bytes")
	_, err = os.Stat(output)
	require.True(t, os.IsNotExist(err))
	// A nil channel would block if the capture pass reached packet consumption.
	require.ErrorContains(t, consumeEmailPass(context.Background(), nil, pipeline.SourcePCAPReplay), "email.reader.max_bytes")
}
