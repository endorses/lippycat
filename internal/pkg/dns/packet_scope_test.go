package dns

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func nativeDNSInfo(t *testing.T, packet gopacket.Packet) capture.PacketInfo {
	t.Helper()
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0", SourcePath: "dns.pcap", ObservationScope: trackerScope(t, "edge", "eth0"), ObservationTime: packet.Metadata().Timestamp, ObservationTimeKnown: true}
}

func TestDNSPacketOwnerContradictoryContextCannotSelectMessages(t *testing.T) {
	for _, udp := range []bool{false, true} {
		for _, kind := range []string{"source-stamp", "interface", "file", "prefix", "oversize"} {
			t.Run(map[bool]string{false: "tcp/", true: "udp/"}[udp]+kind, func(t *testing.T) {
				p, v, _ := newPacketTestOwner(t)
				at := time.Unix(100, 0)
				var packet gopacket.Packet
				if udp {
					packet, _ = trackerPacket(t, false, false, 42000, []string{"native.test"}, at)
				} else {
					packet = nativeDNSPacket(t, false, 100, true, nativeDNSFrame(t, false, 7), at)
				}
				info := nativeDNSInfo(t, packet)
				switch kind {
				case "source-stamp":
					capture.StampObservationScope(packet, trackerScope(t, "another-edge", "eth0"))
				case "interface":
					info.Interface = "eth1"
				case "file":
					facts := info.ObservationScope.Facts()
					facts.InputFile = "another.pcap"
					var err error
					info.ObservationScope, err = observationscope.New(facts)
					require.NoError(t, err)
				case "prefix":
					layer, err := observationscope.NewVLANLayer(0x8100, 7)
					require.NoError(t, err)
					info.NativeEncapsulationScope, err = observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
					require.NoError(t, err)
				case "oversize":
					info.Interface = strings.Repeat("x", observationscope.MaxIdentifierBytes+1)
				}
				p.ProcessPacket(info)
				require.Empty(t, v.messages)
				require.Empty(t, v.packets)
				// An independent original-local permission still preserves forensic data.
				v.independent = true
				p.ProcessPacket(info)
				if kind == "oversize" {
					require.Empty(t, v.packets)
				} else {
					require.Len(t, v.packets, 1)
					require.Nil(t, v.metadata[0].Dns)
				}
			})
		}
	}
}

func TestDNSPacketOwnerNormalizesMissingSourceNamesWithoutCrossingThem(t *testing.T) {
	p, v, _ := newPacketTestOwner(t)
	at := time.Unix(100, 0)
	frame := nativeDNSFrame(t, false, 7)
	feed := func(seq uint32, syn bool, payload []byte, full bool) {
		info := nativeDNSInfo(t, nativeDNSPacket(t, false, seq, syn, payload, at))
		facts := info.ObservationScope.Facts()
		if full {
			facts.InputFile = info.SourcePath
		} else {
			facts.InterfaceName = ""
		}
		var err error
		info.ObservationScope, err = observationscope.New(facts)
		require.NoError(t, err)
		p.ProcessPacket(info)
	}
	feed(100, true, nil, false)
	feed(101, false, frame[:8], true)
	feed(109, false, frame[8:], false)
	require.Len(t, v.messages, 1)
	require.Len(t, v.packets, 2)
}

func TestDNSPacketOwnerUnknownSourceKeepsUDPOriginalLocalSelection(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(map[bool]string{false: "tcp", true: "udp"}[udp], func(t *testing.T) {
			p, v, _ := newPacketTestOwner(t)
			v.selected[42] = true
			at := time.Unix(100, 0)
			packet := nativeDNSPacket(t, false, 100, true, nativeDNSFrame(t, false, 7), at)
			if udp {
				packet, _ = trackerPacket(t, false, false, 42000, []string{"native.test"}, at)
			}
			p.ProcessPacket(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Provenance: &offline.PacketProvenance{}, ObservationTime: at, ObservationTimeKnown: true})
			if udp {
				require.Len(t, v.messages, 1)
				require.Len(t, v.packets, 1)
				require.NotNil(t, v.metadata[0].Dns)
				require.False(t, v.metadata[0].Dns.CorrelatedQuery)
			} else {
				require.Empty(t, v.messages)
				require.Empty(t, v.packets)
			}
		})
	}
}

func TestDNSPacketOwnerFullBudgetRefusalFencesExactCaptureGeneration(t *testing.T) {
	p, v, _ := newPacketTestOwner(t)
	at := time.Unix(100, 0)
	frame := nativeDNSFrame(t, false, 7)
	feed := func(generation uint64, seq uint32, syn bool, payload []byte) {
		packet := nativeDNSPacket(t, false, seq, syn, payload, at)
		capture.StampCapturePolicy(packet, generation)
		p.ProcessPacket(nativeDNSInfo(t, packet))
	}
	for _, generation := range []uint64{1, 2} {
		feed(generation, 100, true, nil)
		feed(generation, 101, false, frame[:8])
	}
	held := uint64(p.available())
	require.True(t, p.reserve(held))
	require.Equal(t, p.cfg.MaxBytes, p.Stats().RetainedBytes)
	feed(1, 109, false, frame[8:])
	p.release(held)
	feed(2, 109, false, frame[8:])
	require.Len(t, v.messages, 1)
	require.Len(t, v.packets, 2)
	for _, info := range v.packets {
		require.EqualValues(t, 2, capture.CapturePolicyGeneration(info.Packet))
	}
	require.EqualValues(t, 2, p.Stats().LostPackets)
}

func TestDNSPacketOwnerFinalReplayHighwaterExpiresBeforeQueuedFlush(t *testing.T) {
	p, v, feed := newPacketTestOwner(t)
	at := time.Unix(100, 0)
	frame := nativeDNSFrame(t, false, 7)
	feed(nativeDNSPacket(t, false, 100, true, nil, at))
	// A complete frame after a sequence gap is queued natively. EOF may flush
	// queued pages, but the reader's final high-water must retire this expired
	// generation before it can manufacture a completed observation.
	feed(nativeDNSPacket(t, false, 102, false, frame, at))
	require.Empty(t, v.messages)
	require.NoError(t, p.RecordFinalReplayObservation(at.Add(p.cfg.MaxAge)))
	require.NoError(t, p.FinishCapture(context.Background()))
	require.Empty(t, v.messages)
	require.Empty(t, v.packets)
	require.Equal(t, at.Add(p.cfg.MaxAge), p.clock.Now())
	require.EqualValues(t, 1, p.Stats().LostPackets)
	require.Equal(t, "expired", p.Stats().FirstFailure)
}
