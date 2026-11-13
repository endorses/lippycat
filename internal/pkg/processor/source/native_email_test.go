package source

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestNativeSourceAllowsDedicatedEmailWithoutOtherSelector(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "email"})
	t.Cleanup(s.radiusProcessor.Close)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	s.ctx = t.Context()
	s.SetDNSProcessor(&repeatStopDNS{})
	require.Error(t, s.SetNativePacketProcessor(&nativeSourceOwner{}))
	released := 0
	require.Error(t, s.PublishRetainedPacket(buildTCPPacket(t, 1), nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { released++ }))
	require.Equal(t, 1, released)
	require.Empty(t, s.Batches())
}
