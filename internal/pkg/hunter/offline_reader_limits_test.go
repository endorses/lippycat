//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestOfflineHunterReaderLimitsCloneAndSeparateArgumentLimit(t *testing.T) {
	config := offlineHunterConfigFixture(t)
	path := config.OfflineFiles[0]
	config.OfflineFiles = make([]string, capture.MaxOfflineSources+1)
	for index := range config.OfflineFiles {
		config.OfflineFiles[index] = path
	}
	limits := capture.DefaultOfflineReaderLimits()
	config.OfflineReaderLimits = &limits
	normalized, err := normalizeOfflineHunterConfig(config)
	require.NoError(t, err)
	limits.MaxFiles = 1
	require.Equal(t, capture.DefaultOfflineMaxFiles, normalized.OfflineReaderLimits.MaxFiles)
	_, err = normalizeOfflineHunterConfig(config)
	require.ErrorContains(t, err, "at most 1")
	config.OfflineFiles = nil
	_, err = normalizeOfflineHunterConfig(config)
	require.ErrorContains(t, err, "require offline files")
}
