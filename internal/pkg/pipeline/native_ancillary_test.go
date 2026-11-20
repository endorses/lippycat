package pipeline

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type ancillaryCountingDecoder struct{ calls *int }

func (d ancillaryCountingDecoder) Decode(data []byte, builder gopacket.PacketBuilder) error {
	*d.calls++
	return layers.LinkTypeEthernet.Decode(data, builder)
}

func TestNativePacketAncillarySnapshotNeverDecodes(t *testing.T) {
	var nilEnvelope *PacketEnvelope
	require.Nil(t, nilEnvelope.NativePacketAncillaryData())
	bare := &PacketEnvelope{Data: []byte{1}, LinkType: layers.LinkTypeEthernet}
	require.Nil(t, bare.NativePacketAncillaryData())
	require.Nil(t, bare.packet, "reading native metadata must not create the fallback packet")
	calls := 0
	packet := gopacket.NewPacket([]byte("borrowed"), ancillaryCountingDecoder{&calls}, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	marker := &struct{ name string }{"immutable"}
	packet.Metadata().AncillaryData = []any{marker}
	e := NewDecodedPacketEnvelope(packet, layers.LinkTypeEthernet)
	require.Zero(t, calls)
	require.Len(t, e.NativePacketAncillaryData(), 1)
	require.Same(t, marker, e.NativePacketAncillaryData()[0])
	require.Same(t, &packet.Metadata().AncillaryData[0], &e.NativePacketAncillaryData()[0], "snapshot borrows the already owned immutable slice")
	require.Zero(t, calls)
	e.ResetDecodedPacket(nil, layers.LinkTypeEthernet)
	require.Nil(t, e.NativePacketAncillaryData())
	e.ResetDecodedPacket(gopacket.NewPacket(nil, gopacket.LayerTypePayload, gopacket.Default), layers.LinkTypeEthernet)
	require.Nil(t, e.NativePacketAncillaryData())
	require.Zero(t, calls)
}
