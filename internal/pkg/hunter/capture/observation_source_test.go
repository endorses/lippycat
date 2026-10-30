//go:build hunter || all

package capture

import (
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

type observationLiveFixture struct{ *startupTestInterface }

func (*observationLiveFixture) Name() string    { return "rack/uplink0" }
func (*observationLiveFixture) IsOffline() bool { return false }

func TestHunterCaptureOwnsPhysicalActivationScope(t *testing.T) {
	path := startupCapturePath(t, 1)
	type observed struct{ field, stamp observationscope.Scope }
	observations := make(chan observed, 2)
	restore := corecapture.SetPacketObserver(func(info *corecapture.PacketInfo) {
		observations <- observed{info.ObservationScope, corecapture.PacketObservationScope(info.Packet)}
	})
	defer restore()
	manager := New(Config{HunterID: "hunter-edge", BufferSize: 8, BaseFilter: "udp", CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&observationLiveFixture{&startupTestInterface{path: path}}}
	}}, t.Context())
	defer manager.Stop()
	var previous observationscope.Scope
	for range 2 {
		require.NoError(t, manager.Start(nil))
		select {
		case <-manager.captureDone:
		case <-time.After(time.Second):
			t.Fatal("fixture capture did not finish")
		}
		select {
		case got := <-observations:
			require.Equal(t, got.field, got.stamp, "scope must exist before the observer publishes the packet")
			require.Equal(t, "hunter-edge", got.field.NodeID())
			require.Equal(t, "rack/uplink0", got.field.InterfaceName(), "scope retains the exact source name rather than its display basename")
			require.NotEmpty(t, got.field.CaptureEpoch())
			require.Empty(t, got.field.ProducerSessionID(), "capture activation does not invent a delivery session")
			_, known := got.field.ObservationDomain()
			require.False(t, known)
			_, known = got.field.Encapsulation()
			require.False(t, known)
			if previous.Available() {
				require.NotEqual(t, previous.CaptureEpoch(), got.field.CaptureEpoch(), "actual handle replacement starts a new physical capture activation")
			}
			previous = got.field
		case <-time.After(time.Second):
			t.Fatal("capture observer did not see the source scope")
		}
	}
}
