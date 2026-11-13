//go:build hunter || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type derivedPrefixForwarder struct{ packets chan gopacket.Packet }

func (f derivedPrefixForwarder) ForwardPacketWithMetadata(packet gopacket.Packet, _ *data.PacketMetadata, _ string, _ layers.LinkType) error {
	f.packets <- packet
	return nil
}

func TestHunterDerivedSIPSelectorRetainsCheckedPrefixWithoutRewritingSource(t *testing.T) {
	for _, vlan := range []bool{false, true} {
		t.Run(map[bool]string{false: "same untagged prefix", true: "original tagged prefix"}[vlan], func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}))
			scope, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "activation", InterfaceName: "eth0", IPVersion: 4, EncapsulationKnown: true})
			require.NoError(t, err)
			tls := selectorTLSPacket(t, selectorClientHello(nil))
			capture.StampObservationScope(tls, scope)
			require.False(t, af.MatchPacket(tls))
			require.Positive(t, af.detector.Telemetry().CacheEntries)
			var path []observationscope.Layer
			if vlan {
				layer, err := observationscope.NewVLANLayer(0x8100, 7)
				require.NoError(t, err)
				path = []observationscope.Layer{layer}
			}
			prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
			require.NoError(t, err)
			tracker := voip.NewCallTracker()
			t.Cleanup(tracker.Shutdown)
			buffers := voip.NewBufferManager(time.Second, 10)
			t.Cleanup(buffers.Close)
			forwarder := derivedPrefixForwarder{packets: make(chan gopacket.Packet, 1)}
			handler := voip.NewHunterForwardHandler(tracker, forwarder, buffers)
			t.Cleanup(handler.Close)
			handler.SetApplicationFilter(af)
			nf := tls.NetworkLayer().NetworkFlow()
			tf := tls.TransportLayer().TransportFlow()
			event, err := sharedsip.Parse([]byte(liveDetectorSIP), sharedsip.OptionsForEndpoints(time.Unix(100, 0), "192.0.2.1:40000", "192.0.2.2:443"))
			require.NoError(t, err)
			source := pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture, ObservationScope: scope, NativeEncapsulationScope: prefix, InterfaceName: "eth0"}
			require.Equal(t, vlan, handler.HandleParsedSIPMessageFromSource([]byte(liveDetectorSIP), event, "192.0.2.1:40000", "192.0.2.2:443", nf, tf, source))
			if vlan {
				select {
				case packet := <-forwarder.packets:
					require.Equal(t, scope, capture.PacketObservationScope(packet))
					actual, known := capture.PacketEncapsulationScope(packet)
					require.True(t, known)
					require.Equal(t, prefix, actual)
					require.NotNil(t, packet.Layer(layers.LayerTypeTCP))
				case <-time.After(time.Second):
					t.Fatal("selected derived SIP missing")
				}
			}
		})
	}
}
