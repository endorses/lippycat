package source

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLocalSourcePacingFrozenAndRequiresFiles(t *testing.T) {
	s, err := NewLocalSourceChecked(LocalSourceConfig{OfflinePace: true, OfflineFiles: []string{finiteLocalFile(t, false)}, BufferSize: 1, BatchSize: 1, BatchBuffer: 1})
	require.NoError(t, err)
	require.True(t, s.config.OfflinePace)
	s.Stop()
	s, err = NewLocalSourceChecked(LocalSourceConfig{OfflinePace: true})
	require.Nil(t, s)
	require.ErrorContains(t, err, "requires offline files")
}
