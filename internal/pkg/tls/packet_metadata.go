//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// MetadataToProto projects complete validated metadata without reparsing bytes.
func MetadataToProto(m *types.TLSMetadata) *data.TLSMetadata {
	if m == nil {
		return nil
	}
	var alpn []string
	if len(m.ALPNProtocols) > 0 {
		alpn = make([]string, len(m.ALPNProtocols))
		copy(alpn, m.ALPNProtocols)
	}
	return &data.TLSMetadata{ClientHelloObserved: m.ClientHelloObserved, EchOffered: m.ClientHelloObserved && m.ECHOffered, Version: m.Version, VersionRaw: uint32(m.VersionRaw), RecordVersion: uint32(m.RecordVersion), HandshakeType: m.HandshakeType, IsServer: m.IsServer, SessionId: m.SessionID, Sni: m.SNI, CipherSuites: packetUint16s(m.CipherSuites), Extensions: packetUint16s(m.Extensions), SupportedGroups: packetUint16s(m.SupportedGroups), SignatureAlgorithms: packetUint16s(m.SignatureAlgos), EcPointFormats: packetUint8s(m.ECPointFormats), AlpnProtocols: alpn, SupportedVersions: packetUint16s(m.SupportedVersions), SelectedCipher: uint32(m.SelectedCipher), Compression: uint32(m.Compression), Ja3: m.JA3Fingerprint, Ja3S: m.JA3SFingerprint, Ja4: m.JA4Fingerprint, CorrelatedPeer: m.CorrelatedPeer, HandshakeTimeMs: m.HandshakeTimeMs, RiskScore: m.RiskScore, RiskFlags: int32(m.RiskFlags)} // #nosec G115 -- bounded risk bitmask
}

func packetUint16s(values []uint16) []uint32 {
	result := make([]uint32, len(values))
	for i, value := range values {
		result[i] = uint32(value)
	}
	return result
}

func packetUint8s(values []uint8) []uint32 {
	result := make([]uint32, len(values))
	for i, value := range values {
		result[i] = uint32(value)
	}
	return result
}

func packetProjectionBytes(m *types.TLSMetadata) uint64 {
	vectors := len(m.CipherSuites) + len(m.Extensions) + len(m.SupportedGroups) + len(m.SignatureAlgos) + len(m.ECPointFormats) + len(m.SupportedVersions)
	return uint64(unsafe.Sizeof(data.TLSMetadata{})) + uint64(vectors)*4 + uint64(len(m.ALPNProtocols))*uint64(unsafe.Sizeof(""))
}
func packetFlowMetadata(packet gopacket.Packet) *data.PacketMetadata {
	m := &data.PacketMetadata{}
	if network := packet.NetworkLayer(); network != nil {
		m.SrcIp = network.NetworkFlow().Src().String()
		m.DstIp = network.NetworkFlow().Dst().String()
	}
	if tcp, ok := packet.TransportLayer().(*layers.TCP); ok {
		m.Transport = "tcp"
		m.SrcPort = uint32(tcp.SrcPort)
		m.DstPort = uint32(tcp.DstPort)
	}
	return m
}
