//go:build hunter || all

package capture

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCaptureRejectsInvalidDeviceListBeforeBufferAllocation(t *testing.T) {
	for _, names := range [][]string{nil, {}, {"valid0", ""}, {"bad\x00device"}} {
		manager := New(Config{Interfaces: names, BufferSize: 8}, t.Context())
		err := manager.Start(nil)
		require.Error(t, err)
		require.Nil(t, manager.packetBuffer)
		require.Nil(t, manager.captureCtx)
	}
}

func TestCaptureOwnsConfiguredNames(t *testing.T) {
	names := []string{"first0"}
	manager := New(Config{Interfaces: names}, t.Context())
	names[0] = "changed0"
	require.Equal(t, []string{"first0"}, manager.interfaces)
}
