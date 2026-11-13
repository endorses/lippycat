package detector

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestCheckedDetectorEncapsulationRefusesUnknownAndIdentityBeforeMutation(t *testing.T) {
	clock := observationclock.NewReplay()
	d, err := NewWithDefaultSignaturesClock(DefaultLimits(), clock)
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	source, err := observationscope.New(observationscope.Facts{InterfaceName: "physical", EncapsulationKnown: true})
	require.NoError(t, err)
	packet := nativeScopeTLSPacket(t)
	packet.Metadata().Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	badIdentity, err := observationscope.New(observationscope.Facts{NodeID: "injected", EncapsulationKnown: true})
	require.NoError(t, err)
	for _, prefix := range []observationscope.Scope{{}, badIdentity} {
		before := d.Telemetry()
		result, err := d.DetectScopedWithEncapsulation(source, prefix, packet)
		require.Nil(t, result)
		require.ErrorIs(t, err, observationscope.ErrInvalidScope)
		require.Equal(t, before, d.Telemetry())
		require.False(t, clock.Known())
	}
}

func TestCheckedDetectorEncapsulationUsesSameAggregateLimitsAndPublicFlowIdentity(t *testing.T) {
	limits := DefaultLimits()
	limits.MaxFlows = 2
	limits.MaxCacheEntries = 2
	d, err := NewWithDefaultSignaturesClock(limits, observationclock.NewLive(nil))
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	source, err := observationscope.New(observationscope.Facts{InterfaceName: "physical", EncapsulationKnown: true})
	require.NoError(t, err)
	packet := nativeScopeTLSPacket(t)
	publicID := d.BuildContext(packet).FlowID
	for _, id := range []uint16{1, 2, 3} {
		vlan, err := observationscope.NewVLANLayer(0x8100, id)
		require.NoError(t, err)
		prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{vlan}})
		require.NoError(t, err)
		result, err := d.DetectScopedWithEncapsulation(source, prefix, packet)
		require.NoError(t, err)
		require.NotNil(t, result)
		require.Equal(t, "TLS", result.Protocol)
		require.Equal(t, publicID, d.BuildContext(packet).FlowID)
		require.LessOrEqual(t, d.Telemetry().FlowEntries, uint64(2))
		require.LessOrEqual(t, d.Telemetry().CacheEntries, uint64(2))
	}
}
