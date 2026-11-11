//go:build hunter || all

package capture

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOfflineManagerPacingFrozenAndRequiresFiles(t *testing.T) {
	manager := New(Config{HunterID: "paced", OfflinePace: true, OfflineFiles: []string{startupCapturePath(t, 0)}, BufferSize: 1}, t.Context())
	require.True(t, manager.captureOptions.OfflinePace)
	require.NoError(t, manager.PrepareBuffer())
	t.Cleanup(manager.Stop)
	invalid := New(Config{HunterID: "live", OfflinePace: true, BufferSize: 1}, t.Context())
	require.ErrorContains(t, invalid.PrepareBuffer(), "requires offline files")
	require.Nil(t, invalid.GetPacketBuffer())
}
