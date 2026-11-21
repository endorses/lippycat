//go:build hunter || all

package voip_test

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type observedCounterForwarder struct {
	manager   *forwarding.Manager
	forwarded int
}

func (f *observedCounterForwarder) WithObservedCaptureBoundary(generation uint64, apply func() bool) bool {
	return f.manager.WithObservedCaptureBoundary(generation, apply)
}

func (f *observedCounterForwarder) ForwardPacketWithMetadata(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType) error {
	f.forwarded++
	return nil
}

func TestHunterSIPObservedBoundaryCounterRecordsCallsNotProducts(t *testing.T) {
	collector := hunterstats.New()
	newManager := func() *forwarding.Manager {
		ctx, cancel := context.WithCancel(t.Context())
		m := forwarding.New(forwarding.Config{DeferAdmission: true}, collector, nil, ctx, nil)
		t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
		return m
	}
	old := newManager()
	forwarder := &observedCounterForwarder{manager: old}
	handler := voip.NewHunterForwardHandler(nil, forwarder, nil)
	defer handler.Close()
	network := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 250}, []byte{192, 0, 2, 251})
	transport := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc5})
	epoch := collector.ToProto(0).CounterEpoch
	require.NoError(t, old.Close())
	for _, message := range [][]byte{[]byte("OPTIONS sip:one@example.test SIP/2.0\r\n\r\n"), make([]byte, 1000)} {
		require.False(t, handler.HandleSIPMessage(message, "retired-call", "192.0.2.250:5060", "192.0.2.251:5061", network, transport))
	}
	require.EqualValues(t, 2, collector.GetObservedCaptureBoundaryRefusedAttempts())
	require.EqualValues(t, 2, collector.ToProto(0).BatchChannelDrops)
	require.Zero(t, forwarder.forwarded)
	// An admitted callback can itself return false. Its parse/selection outcome
	// must not be reclassified as a refusal of the observed-capture boundary.
	forwarder.manager = newManager()
	require.False(t, handler.HandleSIPMessage(nil, "", "192.0.2.250:5060", "192.0.2.251:5061", network, transport))
	require.EqualValues(t, 2, collector.GetObservedCaptureBoundaryRefusedAttempts())
	require.Equal(t, epoch, collector.ToProto(0).CounterEpoch)
	require.Zero(t, collector.GetRetirementDiscards())
}
