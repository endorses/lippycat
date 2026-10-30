//go:build hunter || all

package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterUDPScopeBridgePreservesBorrowedPacket(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "requested", ObservationDomainKnown: true})
	require.NoError(t, err)
	previous, err := observationscope.New(observationscope.Facts{CaptureEpoch: "previous"})
	require.NoError(t, err)
	for _, test := range []struct {
		name      string
		original  observationscope.Scope
		requested observationscope.Scope
		want      observationscope.Scope
		private   bool
	}{
		{name: "new stamp", requested: scope, want: scope, private: true},
		{name: "replacement stamp", original: previous, requested: scope, want: scope, private: true},
		{name: "identical stamp", original: scope, requested: scope, want: scope},
		{name: "unavailable retains existing stamp", original: previous, want: previous},
		{name: "unavailable remains unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			forwarder := &recordingHunterForwarder{}
			buffers := NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			handler := NewUDPPacketHandler(TestCallTracker(t), forwarder, buffers)
			t.Cleanup(handler.Close)
			require.NoError(t, handler.SetCapturePolicies(CapturePolicies{Signalling: SignallingAll, Media: MediaLocal}, nil))
			packet := createUDPPacket(5060, 5060, policySIPMessage("INVITE", "alice", "alice-tag"))
			packet.Metadata().Timestamp = time.Unix(1700000000, 1234)
			packet.Metadata().CaptureLength = len(packet.Data())
			packet.Metadata().Length = len(packet.Data())
			packet.Metadata().InterfaceIndex = 17
			packet.Metadata().AncillaryData = []any{"backend-fact"}
			capture.StampCapturePolicy(packet, 7)
			capture.StampObservationScope(packet, test.original)
			before := *packet.Metadata()
			before.AncillaryData = append([]any(nil), before.AncillaryData...)
			require.True(t, handler.HandleUDPPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, ObservationScope: test.requested}, packet.TransportLayer().(*layers.UDP)))
			handler.Close()
			require.Equal(t, before, *packet.Metadata(), "scope propagation cannot mutate metadata already shared with capture observers")
			require.Equal(t, 1, forwarder.count())
			forwarded := forwarder.records[0].packet
			require.Equal(t, test.want, capture.PacketObservationScope(forwarded))
			require.Equal(t, !test.private, forwarded == packet, "only a changed available scope needs private metadata")
			forwardedMetadata := *forwarded.Metadata()
			forwardedMetadata.AncillaryData = before.AncillaryData
			require.Equal(t, before, forwardedMetadata, "scope stamp is the only changed metadata")
			require.Same(t, &packet.Data()[0], &forwarded.Data()[0])
			require.Equal(t, uint64(7), capture.CapturePolicyGeneration(forwarded))
			require.Equal(t, "backend-fact", forwarded.Metadata().AncillaryData[0])
		})
	}
}
