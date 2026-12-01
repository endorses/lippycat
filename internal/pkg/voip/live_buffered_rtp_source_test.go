//go:build hunter || all

package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLiveBufferedRTPPreservesMirroredPhysicalSource(t *testing.T) {
	t.Run("native stamp", func(t *testing.T) { testLiveBufferedRTPMirroredSource(t, true) })
	t.Run("explicit original", func(t *testing.T) { testLiveBufferedRTPMirroredSource(t, false) })
}

func testLiveBufferedRTPMirroredSource(t *testing.T, stamped bool) {
	t.Helper()
	const rawCallID = "policy-call"
	const domain = 7
	owner := sipretention.New(1<<20, 1<<20)
	buffer := NewBufferManager(time.Minute, 4)
	require.NoError(t, buffer.SetSIPRetention(owner))
	t.Cleanup(buffer.Close)
	tracker := TestCallTracker(t)
	forwarder := &localProofForwarder{localRecords: make(chan localProofRecord, 4)}
	processor := NewVoIPPacketProcessorWithContext(t.Context(), tracker, forwarder, buffer)
	t.Cleanup(processor.Close)
	processor.SetSMSObservationDomain(domain)
	filter := &pendingRTPMatcher{}
	none := capturepolicy.FilterSelectionProof{}
	filter.active.Store(&none)
	processor.SetApplicationFilter(filter)

	at := time.Now()
	observed := func(packet gopacket.Packet, iface string, index int, link layers.LinkType) capture.PacketInfo {
		facts, err := observationscope.New(observationscope.Facts{NodeID: "edge", ProducerSessionID: "producer", CaptureEpoch: "activation", InterfaceName: iface, InterfaceIndex: uint32(index), InterfaceIndexKnown: true})
		require.NoError(t, err)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data()), Length: len(packet.Data()), InterfaceIndex: index}
		capture.StampObservationScope(packet, facts)
		capture.StampCapturePolicy(packet, 1)
		return capture.PacketInfo{Packet: packet, Interface: iface, LinkType: link, ObservationScope: facts}
	}
	sip := observed(createUDPPacket(5060, 5060, policySIPMessage("INVITE", "alice", "a")), "mirror-sip", 3, layers.LinkTypeEthernet)
	ethernet := createUDPPacket(30000, 45000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})
	media := observed(gopacket.NewPacket(ethernet.Data()[14:], layers.LayerTypeIPv4, gopacket.Default), "mirror-media", 9, layers.LinkTypeIPv4)
	var err error
	media.Original, err = capture.NewOriginalRecord(media.Packet.Data(), media.LinkType, media.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
	require.NoError(t, err)
	prefix, known := capture.OriginalPacketEncapsulation(media.Original)
	require.True(t, known)
	media.NativeEncapsulationScope = prefix
	if stamped {
		view, err := packetview.Apply(media.Original.Data(), media.Original.LinkType(), media.Original.Recipe())
		require.NoError(t, err)
		*view.Packet.Metadata() = *media.Packet.Metadata()
		media.Packet = view.Packet
		capture.StampOriginalRecord(media.Packet, media.Original)
	}
	scope, err := processor.udpHandler.capturePolicy.correlationKey(sip)
	require.NoError(t, err)
	mediaScope, err := processor.udpHandler.capturePolicy.correlationKey(media)
	require.NoError(t, err)
	require.NotEmpty(t, scope)
	require.Equal(t, scope, mediaScope)
	callID := HunterCallKey(rawCallID, scope)
	require.NotNil(t, tracker.GetOrCreateCallScopedAt(rawCallID, scope, sip.LinkType, at))
	sdp := "v=0\r\nc=IN IP4 192.168.1.200\r\nm=audio 45000 RTP/AVP 0\r\n"
	tracker.ExtractPortFromSDP(sdp, callID)
	require.False(t, buffer.AddSIPPacket(callID, nil, &CallMetadata{CallID: rawCallID, CorrelationKey: scope, SDPBody: sdp}, sip.Interface, sip.LinkType))

	packetCost, err := packetBufferCost(media.Packet)
	require.NoError(t, err)
	wantPayload := owner.Snapshot().PayloadBytes + packetCost.Payload
	if !stamped {
		wantPayload += uint64(len(media.Original.Data()))
	}
	require.False(t, processor.ProcessPacket(media))
	require.Equal(t, wantPayload, owner.Snapshot().PayloadBytes, "retain each backing under the original packet charge")
	require.Len(t, buffer.buffers[callID].rtpPackets, 1)
	proof := capturepolicy.FilterSelectionProof{"identity": {1}}
	filter.active.Store(&proof)
	require.False(t, processor.ProcessPacket(sip))
	processor.udpHandler.orchestrator.Close()
	close(forwarder.localRecords)
	var retained []localProofRecord
	for record := range forwarder.localRecords {
		if record.info.Packet.TransportLayer().(*layers.UDP).DstPort == 45000 {
			retained = append(retained, record)
		}
	}
	require.Len(t, retained, 1)
	record := retained[0]
	require.Equal(t, media.Interface, record.info.Interface)
	require.Equal(t, media.LinkType, record.info.LinkType)
	require.Same(t, media.Original, record.info.OriginalRecord())
	require.Equal(t, media.ObservationScope, record.info.ObservationScope)
	require.Equal(t, media.NativeEncapsulationScope, record.info.NativeEncapsulationScope)
	require.EqualValues(t, 9, capture.CaptureInterfaceIndex(record.info.Packet))
	require.Equal(t, media.Packet.Metadata().CaptureInfo, record.info.Packet.Metadata().CaptureInfo)
	require.Same(t, media.Packet, record.info.Packet)
	require.Equal(t, []string{"identity"}, record.inherited)
	require.Empty(t, record.direct)
	require.True(t, record.current())
	buffer.Close()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
