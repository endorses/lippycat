package source

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestNativeSourceCapturePayloadConfigAndSharedPool(t *testing.T) {
	for _, requested := range []uint64{0, 400} {
		source := NewLocalSource(LocalSourceConfig{Interfaces: []string{"source-a", "source-b"}, BufferSize: 4, CapturePayloadBytes: requested})
		t.Cleanup(source.radiusProcessor.Close)
		source.ctx = t.Context()
		buffer, err := source.newPacketBuffer()
		require.NoError(t, err)
		t.Cleanup(buffer.Close)
		expected := requested
		if expected == 0 {
			expected = capture.DefaultInputPayloadBytes
		}
		require.Equal(t, expected, source.config.CapturePayloadBytes)
		snapshot := buffer.Snapshot()
		require.Equal(t, expected, snapshot.InputPayloadByteLimit)
		require.Equal(t, expected/4*3+(expected%4*3)/4, snapshot.RegularInputPayloadByteLimit)
	}
}
