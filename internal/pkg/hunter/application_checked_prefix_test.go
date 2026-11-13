//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestNativeSelectorKnownEmptySourceCannotSuppressCheckedVLAN(t *testing.T) {
	for _, vlan := range []uint16{7, 8} {
		t.Run(map[bool]string{true: "same", false: "different"}[vlan == 7], func(t *testing.T) {
			af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewLive(nil))
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			scope, err := observationscope.New(observationscope.Facts{InterfaceName: "physical", EncapsulationKnown: true})
			require.NoError(t, err)
			first := liveDetectorVLANPacket(t, 7, selectorClientHello(nil))
			second := liveDetectorVLANPacket(t, vlan, []byte(liveDetectorSIP))
			capture.StampObservationScope(first, scope)
			capture.StampObservationScope(second, scope)
			require.False(t, af.MatchPacket(first))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			require.Equal(t, vlan != 7, af.MatchPacket(second))
			require.Equal(t, scope, capture.PacketObservationScope(first))
			require.Equal(t, scope, capture.PacketObservationScope(second))
		})
	}
}

func TestNativeSelectorUnavailableCheckedPrefixHasNoDetectorMutation(t *testing.T) {
	af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), observationclock.NewLive(nil))
	require.NoError(t, err)
	t.Cleanup(af.Close)
	scope, err := observationscope.New(observationscope.Facts{InterfaceName: "physical", EncapsulationKnown: true})
	require.NoError(t, err)
	packet := gopacket.NewPacket([]byte("opaque"), gopacket.LayerTypePayload, gopacket.Default)
	capture.StampObservationScope(packet, scope)
	before := af.detector.Telemetry()
	require.Nil(t, af.detectPacket(packet))
	require.Equal(t, before, af.detector.Telemetry())
	require.Equal(t, scope, capture.PacketObservationScope(packet))
}
