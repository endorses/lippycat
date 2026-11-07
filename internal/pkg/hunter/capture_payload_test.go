//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestHunterCapturePayloadTypedOmissionAndFullWidth(t *testing.T) {
	for _, request := range []uint64{0, 17, ^uint64(0)} {
		config, err := NormalizeResourceConfig(Config{CapturePayloadBytes: request})
		require.NoError(t, err)
		expected := request
		if expected == 0 {
			expected = capture.DefaultInputPayloadBytes
		}
		require.Equal(t, expected, config.CapturePayloadBytes)
	}
}
