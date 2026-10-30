//go:build hunter || all

package forwarding

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestForwardingConversionPreservesObservationScope(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "capture-1", ObservationDomainKnown: true})
	require.NoError(t, err)
	info := sipPacketInfo(t)
	capture.StampObservationScope(info.Packet, scope)
	require.Equal(t, scope, convertPacket(info, nil).Source.ObservationScope)
	info.ObservationScope, err = observationscope.New(observationscope.Facts{CaptureEpoch: "explicit-record"})
	require.NoError(t, err)
	require.Equal(t, info.ObservationScope, convertPacket(info, nil).Source.ObservationScope)
	require.False(t, convertPacket(capture.PacketInfo{}, nil).Source.ObservationScope.Available())
}
