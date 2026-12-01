package voip

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type tcpOriginalTestContext struct{ info gopacket.CaptureInfo }

func (c tcpOriginalTestContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }

type tcpOriginalTestDelivery struct {
	callID    string
	originals *TCPContributors
	retainErr error
}

type tcpOriginalTestHandler struct {
	output chan tcpOriginalTestDelivery
}

func (h *tcpOriginalTestHandler) HandleSIPMessage([]byte, string, string, string, gopacket.Flow, gopacket.Flow) bool {
	return false
}

func (h *tcpOriginalTestHandler) HandleRetainedParsedSIPMessageWithTCPOriginals(_ []byte, event sharedsip.Event, _, _ string, _, _ gopacket.Flow, _ pipeline.SourceProvenance, _ *sipretention.Lease, originals *TCPContributors) bool {
	retained, err := originals.Retain()
	h.output <- tcpOriginalTestDelivery{callID: event.CallID, originals: retained, retainErr: err}
	return err == nil
}

func tcpOriginalTestPacket(t *testing.T, ordinal uint64, seq uint32, syn bool, payload []byte) capture.PacketInfo {
	t.Helper()
	link := layers.LinkTypeEthernet
	scope, err := observationscope.New(observationscope.Facts{
		InputFile: "tcp.pcap", FileArgumentIndexKnown: true, IPVersion: observationscope.IPv4,
	})
	require.NoError(t, err)
	eth := &layers.Ethernet{
		SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	tcp := &layers.TCP{SrcPort: 60001, DstPort: 5060, Seq: seq, SYN: syn, ACK: !syn, Window: 65535}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	wire := buf.Bytes()
	packet := gopacket.NewPacket(wire, link, gopacket.Default)
	info := gopacket.CaptureInfo{Timestamp: time.Unix(100, int64(ordinal)), CaptureLength: len(wire), Length: len(wire)}
	packet.Metadata().CaptureInfo = info
	capture.StampObservationScope(packet, scope)
	return capture.PacketInfo{LinkType: link, Packet: packet, ObservationScope: scope, SourcePath: "tcp.pcap",
		Provenance: &offline.PacketProvenance{
			Context:    offline.CaptureContext{Format: offline.CaptureFormatPCAP},
			SourcePath: "tcp.pcap", PhysicalOrdinal: ordinal,
			OriginalCapture: info, EffectiveCapture: info, OriginalLinkType: link, EffectiveLinkType: link,
		}}
}

func TestNativeTCPOriginalsFollowQueuedPagesAndExactMessageExtent(t *testing.T) {
	for _, test := range []struct {
		name      string
		coalesced bool
		mixed     bool
	}{
		{name: "out-of-order-multiple-pages"},
		{name: "coalesced-messages", coalesced: true},
		{name: "mixed-observation-scopes", mixed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			owner := sipretention.New(0, 0)
			cfg := DefaultConfig()
			cfg.SIPRetention = owner
			handler := &tcpOriginalTestHandler{output: make(chan tcpOriginalTestDelivery, 3)}
			factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
			assembler := reassembly.NewAssembler(reassembly.NewStreamPool(factory))
			assembler.PageRetention = factory.PageRetention()
			assembler.RejectConflictingOverlaps = true
			t.Cleanup(func() {
				assembler.FlushAll()
				require.NoError(t, factory.Shutdown())
			})

			feed := func(input capture.PacketInfo, eligible bool) {
				t.Helper()
				item, release, err := RetainTCPOriginal(input, owner)
				require.NoError(t, err)
				ci := input.Packet.Metadata().CaptureInfo
				if eligible {
					require.NotNil(t, item)
					defer release()
					ci.AncillaryData = append(ci.AncillaryData, item)
				} else {
					require.Nil(t, item)
				}
				assembler.AssembleWithContext(input.Packet.NetworkLayer().NetworkFlow(), input.Packet.TransportLayer().(*layers.TCP), tcpOriginalTestContext{ci})
			}
			base := uint32(0xffffffbd)
			feed(tcpOriginalTestPacket(t, 0, base-1, true, nil), false)
			content := bytes.Repeat([]byte("X"), 2700)
			raw := fmt.Appendf(nil, "OPTIONS sip:example.test SIP/2.0\nCall-ID: first\nContent-Length: %d\n\n", len(content))
			raw = append(raw, content...)
			if test.coalesced {
				raw = append(raw, []byte("OPTIONS sip:example.test SIP/2.0\r\nCall-ID: second\r\nContent-Length: 0\r\n\r\n")...)
				feed(tcpOriginalTestPacket(t, 1, base, false, raw), true)
			} else {
				const split = 77
				tail := tcpOriginalTestPacket(t, 1, base+split, false, raw[split:])
				head := tcpOriginalTestPacket(t, 2, base, false, raw[:split])
				if test.mixed {
					facts := head.ObservationScope.Facts()
					facts.CaptureEpoch = "another-pass"
					scope, err := observationscope.New(facts)
					require.NoError(t, err)
					head.ObservationScope = scope
					capture.StampObservationScope(head.Packet, scope)
				}
				feed(tail, true)
				feed(head, true)
				t.Cleanup(func() { require.Empty(t, handler.output) })
				result := waitTCPOriginalDelivery(t, handler)
				t.Cleanup(result.originals.Release)
				require.Equal(t, "first", result.callID)
				if test.mixed {
					require.Nil(t, result.originals)
				} else {
					require.Len(t, result.originals.Records(), 2)
					require.Zero(t, result.originals.LiveCaptureGeneration())
					for i, packet := range []capture.PacketInfo{tail, head} {
						record := result.originals.Records()[i]
						require.Equal(t, packet.Packet.Data(), record.Data())
						require.Equal(t, packet.LinkType, record.LinkType())
						require.Equal(t, packet.Provenance.OriginalCapture.Timestamp, record.CaptureInfo().Timestamp)
					}
				}
				assembler.FlushAll()
				factory.streamWorkers.Wait()
				if !test.mixed {
					require.EqualValues(t, len(tail.Packet.Data())+len(head.Packet.Data()), owner.Snapshot().PayloadBytes)
				}
				result.originals.Release()
			}
			if test.coalesced {
				for _, id := range []string{"first", "second"} {
					result := waitTCPOriginalDelivery(t, handler)
					require.Equal(t, id, result.callID)
					require.Nil(t, result.originals)
				}
				assembler.FlushAll()
				factory.streamWorkers.Wait()
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func waitTCPOriginalDelivery(t *testing.T, handler *tcpOriginalTestHandler) tcpOriginalTestDelivery {
	t.Helper()
	select {
	case result := <-handler.output:
		require.NoError(t, result.retainErr)
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("native TCP SIP handler was not called")
		return tcpOriginalTestDelivery{}
	}
}

func TestNativeTCPOriginalPrechargesFullFrameAndRefusesIncompleteCapture(t *testing.T) {
	packet := tcpOriginalTestPacket(t, 0, 1, false, []byte("test"))
	owner := sipretention.New(uint64(len(packet.Packet.Data())-1), 0)
	marker, release, err := RetainTCPOriginal(packet, owner)
	require.ErrorIs(t, err, sipretention.ErrPayloadFull)
	require.Nil(t, marker)
	require.Nil(t, release)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)

	packet.Provenance.OriginalCapture.Length++
	marker, release, err = RetainTCPOriginal(packet, owner)
	require.NoError(t, err)
	require.Nil(t, marker)
	require.Nil(t, release)
	require.EqualValues(t, 1, owner.Snapshot().PayloadRejected)
}

func TestNativeTCPOriginalChecksStampedIdentityView(t *testing.T) {
	for _, mode := range []string{"identity", "different-frame", "different-capture", "nonidentity-recipe", "fragment-backing", "different-observation-scope"} {
		t.Run(mode, func(t *testing.T) {
			info := tcpOriginalTestPacket(t, 0, 1, false, []byte("native TCP bytes"))
			data := bytes.Clone(info.Packet.Data())
			ci := info.Provenance.OriginalCapture
			recipe := packetview.Recipe{Version: packetview.Version}
			switch mode {
			case "different-frame":
				data[len(data)-1] ^= 0xff
			case "different-capture":
				ci.Timestamp = ci.Timestamp.Add(time.Second)
			case "nonidentity-recipe":
				recipe.Steps = []packetview.Step{{Kind: packetview.VXLAN}}
			case "fragment-backing":
				info.Provenance.Contributors = offline.Locator{BackingID: 1}
			case "different-observation-scope":
				facts := info.ObservationScope.Facts()
				facts.CaptureEpoch = "inconsistent"
				scope, err := observationscope.New(facts)
				require.NoError(t, err)
				info.ObservationScope = scope
			}
			record, err := packetview.NewOriginalRecord(data, info.LinkType, ci, recipe)
			require.NoError(t, err)
			info.Provenance.ViewRecipe = &recipe
			capture.StampOriginalRecord(info.Packet, record)
			owner := sipretention.New(0, 0)
			marker, release, err := RetainTCPOriginal(info, owner)
			require.NoError(t, err)
			if mode == "identity" {
				require.NotNil(t, marker)
				require.Equal(t, data, marker.(*tcpOriginalMarker).record.Data())
				require.EqualValues(t, len(data), owner.Snapshot().PayloadBytes)
				release()
			} else {
				require.Nil(t, marker)
				require.Nil(t, release)
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestNativeLiveTCPOriginalRequiresReceiveTimeCaptureStamp(t *testing.T) {
	info := tcpOriginalTestPacket(t, 0, 1, false, []byte("native TCP bytes"))
	info.Provenance, info.SourcePath = nil, ""
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: "tap", CaptureEpoch: "activation", InterfaceName: "eth0", LiveHandleIndexKnown: true,
	})
	require.NoError(t, err)
	info.ObservationScope = scope
	capture.StampObservationScope(info.Packet, scope)
	capture.StampCapturePolicy(info.Packet, 7)
	record, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	capture.StampOriginalRecord(info.Packet, record)

	owner := sipretention.New(0, 0)
	marker, release, err := RetainTCPOriginal(info, owner)
	require.NoError(t, err)
	require.Nil(t, marker)
	require.Nil(t, release)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestNativeLiveTCPOriginalGroupsRequireOneObservationAndPolicyPublication(t *testing.T) {
	for _, mode := range []string{"same-publication", "different-handle", "different-publication", "different-parser-generation", "conflict"} {
		t.Run(mode, func(t *testing.T) {
			owner := sipretention.New(0, 0)
			cfg := DefaultConfig()
			cfg.SIPRetention = owner
			handler := &tcpOriginalTestHandler{output: make(chan tcpOriginalTestDelivery, 4)}
			factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
			assembler := reassembly.NewAssembler(reassembly.NewStreamPool(factory))
			assembler.PageRetention = factory.PageRetention()
			assembler.RejectConflictingOverlaps = true
			t.Cleanup(func() {
				assembler.FlushAll()
				require.NoError(t, factory.Shutdown())
			})

			feed := func(input capture.PacketInfo, markLive bool, generation, parserGeneration uint64, handle uint32) {
				t.Helper()
				ci := input.Packet.Metadata().CaptureInfo
				if markLive {
					item, release, err := RetainTCPOriginal(input, owner)
					require.NoError(t, err)
					require.NotNil(t, item)
					defer release()
					// The capture package mints live stamps. Exercise parser state
					// after stamp validation with independently chosen generations.
					marker := item.(*tcpOriginalMarker)
					marker.observation.liveGeneration = generation
					marker.observation.liveHandle = handle
					marker.parserGeneration = parserGeneration
					ci.AncillaryData = append(ci.AncillaryData, marker)
				}
				packet := input.Packet
				assembler.AssembleWithContext(packet.NetworkLayer().NetworkFlow(), packet.TransportLayer().(*layers.TCP), tcpOriginalTestContext{ci})
			}
			const sequence, split, generation, handle = 100, 33, 7, 4
			feed(tcpOriginalTestPacket(t, 0, sequence-1, true, nil), false, 0, 0, 0)
			msg := []byte("OPTIONS sip:live@example.test SIP/2.0\r\nCall-ID: live\r\nContent-Length: 0\r\n\r\n")
			tail := tcpOriginalTestPacket(t, 1, sequence+split, false, msg[split:])
			feed(tail, true, generation, 0, handle)
			headGeneration, headHandle, headParserGeneration := uint64(generation), uint32(handle), uint64(0)
			switch mode {
			case "different-handle":
				headHandle++
			case "different-publication":
				headGeneration++
			case "different-parser-generation":
				headParserGeneration++
			case "conflict":
				badTail := bytes.Clone(msg[split:])
				badTail[0] ^= 0xff
				feed(tcpOriginalTestPacket(t, 2, sequence+split, false, badTail), true, generation, 0, handle)
			}
			head := tcpOriginalTestPacket(t, 3, sequence, false, msg[:split])
			feed(head, true, headGeneration, headParserGeneration, headHandle)
			assembler.FlushAll()
			factory.streamWorkers.Wait()

			if mode == "conflict" {
				require.Empty(t, handler.output)
			} else {
				result := waitTCPOriginalDelivery(t, handler)
				t.Cleanup(result.originals.Release)
				require.Equal(t, "live", result.callID)
				if mode == "same-publication" {
					require.EqualValues(t, generation, result.originals.LiveCaptureGeneration())
					provenance, ordinals := result.originals.LiveObservation()
					require.EqualValues(t, generation, provenance.PolicyGeneration)
					require.EqualValues(t, handle, provenance.HandleIndex)
					require.EqualValues(t, 1, provenance.CompletionOrdinal)
					require.Equal(t, []uint64{1, 3}, ordinals)
					require.Len(t, result.originals.Records(), 2)
					require.Equal(t, tail.Packet.Data(), result.originals.Records()[0].Data())
					require.Equal(t, head.Packet.Data(), result.originals.Records()[1].Data())
				} else {
					require.Nil(t, result.originals)
				}
				result.originals.Release()
				require.Zero(t, result.originals.LiveCaptureGeneration())
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
			require.Empty(t, handler.output)
		})
	}
}
