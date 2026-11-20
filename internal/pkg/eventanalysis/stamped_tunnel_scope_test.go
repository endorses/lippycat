package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCheckedStampedTunnelWithoutOriginalCompletesTLS(t *testing.T) {
	for _, dedicated := range []bool{false, true} {
		for _, path := range []string{"direct", "native"} {
			name := "general/" + path
			if dedicated {
				name = "dedicated/" + path
			}
			t.Run(name, func(t *testing.T) {
				var r *Runtime
				var dispatcher *events.Dispatcher
				var sink *memorySink
				if dedicated {
					r, dispatcher, sink = selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{443}})
				} else {
					r, dispatcher, sink = testRuntime(t, 64)
					t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
				}
				at := time.Unix(66000, 0)
				hello, split := testClientHello(), 5
				calls := 0
				for i, segment := range []struct {
					seq     uint32
					syn     bool
					payload []byte
				}{{1000, true, nil}, {1001, false, hello[:split]}, {1001 + uint32(split), false, hello[split:]}} {
					info := tunnelScopePacket(t, tcpPacket(t, 40000, 443, segment.seq, segment.syn, segment.payload, at.Add(time.Duration(i)*time.Millisecond)), "vxlan", 7)
					info.Original = nil
					require.NoError(t, capture.StampDerivedEncapsulation(info.Packet, info.NativeEncapsulationScope))
					capture.StampObservationScope(info.Packet, info.ObservationScope)
					require.Nil(t, info.OriginalRecord())
					if dedicated {
						// The dedicated path may inspect Metadata, but must never
						// force this borrowed caller's application decoder.
						lazy := gopacket.NewPacket(info.Packet.Data(), dnsCountingLocalDecoder{&calls}, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
						*lazy.Metadata() = *info.Packet.Metadata()
						info.Packet = lazy
					}
					if path == "direct" {
						require.NoError(t, r.ObservePacket(Source{NodeID: "node"}, info))
					} else {
						e := captureadapter.FromPacketInfo(info)
						require.Nil(t, e.Original)
						require.NoError(t, r.ObserveEnvelopes(Source{NodeID: "node"}, []*pipeline.PacketEnvelope{e}))
					}
				}
				r.EOF()
				completed := 0
				for _, event := range parserIdentityEvents(t, dispatcher, sink) {
					if event, ok := event.(events.TLSEvent); ok {
						completed++
						require.True(t, at.Add(2*time.Millisecond).Equal(event.Envelope().Timestamp))
						_, known := event.Envelope().Provenance.ObservationScope.Encapsulation()
						require.False(t, known, "checked prefix does not rewrite immutable source facts")
					}
				}
				require.Equal(t, 1, completed)
				require.Zero(t, calls)
				require.Zero(t, r.ReassemblyRetentionStats().Used)
			})
		}
	}
}

func TestCheckedStampedTunnelCannotBeErasedByEmptySource(t *testing.T) {
	r, _, _ := selectedTLSRuntime(t, &TLSConfig{Ports: []uint16{443}})
	info := tunnelScopePacket(t, tcpPacket(t, 40000, 443, 1000, true, nil, time.Unix(66100, 0)), "vxlan", 7)
	info.Original = nil
	require.NoError(t, capture.StampDerivedEncapsulation(info.Packet, info.NativeEncapsulationScope))
	empty := associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})
	e := captureadapter.FromPacketInfo(info)
	require.Error(t, r.ObserveEnvelopes(Source{CheckedEncapsulationScope: empty}, []*pipeline.PacketEnvelope{e}))
	require.False(t, r.watermarkKnown)
	require.Zero(t, r.identity.Stats().Lookups)
	require.Empty(t, r.activeTCPFlows)
	// Keep the declared decoder link explicit: stripped data is Ethernet, not
	// the original tunnel's outer transport representation.
	require.Equal(t, layers.LinkTypeEthernet, e.LinkType)
}
