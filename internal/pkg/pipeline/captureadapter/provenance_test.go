package captureadapter

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestOfflineProvenanceRoundTrip(t *testing.T) {
	info := capture.PacketInfo{Packet: gopacket.NewPacket(make([]byte, 60), layers.LinkTypeEthernet, gopacket.Default), LinkType: layers.LinkTypeEthernet, Interface: "source", SourcePath: "/capture", SourceIndex: 7, SourceSequence: 12, SourceInterfaceID: 3, Provenance: &offline.PacketProvenance{Derived: true, SourceIndex: 7, PhysicalOrdinal: 33, LogicalSequence: 12}}
	envelope := FromPacketInfo(info, pipeline.SourcePCAPReplay)
	result := ToPacketInfo(envelope)
	require.Equal(t, info.SourceIndex, result.SourceIndex)
	require.Equal(t, info.SourceSequence, result.SourceSequence)
	require.Equal(t, info.SourceInterfaceID, result.SourceInterfaceID)
	require.Equal(t, info.SourcePath, result.SourcePath)
	require.Same(t, info.Provenance, result.Provenance)
}

func TestLiveInterfaceIndexSurvivesEnvelopeWireAndDecode(t *testing.T) {
	packet := gopacket.NewPacket([]byte{0x45, 0, 0, 20}, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{InterfaceIndex: 37, CaptureLength: 4, Length: 20}
	info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, Interface: "backend-source", SourceInterfaceID: 99}
	envelope := FromPacketInfo(info, pipeline.SourceLiveCapture)
	require.EqualValues(t, 37, envelope.Source.InterfaceIndex, "live identity comes from backend metadata, not an offline-file interface ID")
	wire, err := grpcadapter.ToCapturedPacket(envelope)
	require.NoError(t, err)
	require.EqualValues(t, 37, wire.InterfaceIndex)
	received, err := grpcadapter.FromCapturedPacket(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	out := ToPacketInfo(received)
	require.Equal(t, 37, out.Packet.Metadata().InterfaceIndex)
	require.Zero(t, out.SourceInterfaceID, "live or remote interface indices must not create an offline-file domain")
	redecoded := FromPacketInfo(out, pipeline.SourceGRPC)
	require.EqualValues(t, 37, redecoded.Source.InterfaceIndex, "remote provenance must survive a local packet processing round trip")
}

func TestReplayInterfaceIDDoesNotUseLiveMetadataIndex(t *testing.T) {
	packet := gopacket.NewPacket([]byte{0x45}, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().InterfaceIndex = 37
	envelope := FromPacketInfo(capture.PacketInfo{Packet: packet, SourceInterfaceID: 3, SourcePath: "/capture"}, pipeline.SourcePCAPReplay)
	require.EqualValues(t, 3, envelope.Source.InterfaceIndex)
	require.EqualValues(t, 3, ToPacketInfo(envelope).SourceInterfaceID)
}
