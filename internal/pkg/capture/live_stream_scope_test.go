package capture

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestLiveStreamNamespacePreservesFactsAndCheckedPacketPrefix(t *testing.T) {
	raw := fragmentEthernet(t, udpFragmentFrames(t, false, 5060, []byte(strings.Repeat("payload", 8)))[0], false).Data()
	base, err := observationscope.New(observationscope.Facts{NodeID: "node", InterfaceName: "physical", InterfaceIndexKnown: true, ObservationDomainKnown: true, EncapsulationKnown: true})
	require.NoError(t, err)
	var namespaces []string
	for _, vlan := range []uint16{1, 2} {
		packet := gopacket.NewPacket(espCacheVLAN(t, raw, vlan), layers.LinkTypeEthernet, gopacket.Default)
		packet.Metadata().InterfaceIndex = 99
		StampObservationScope(packet, base)
		key, err := LiveStreamNamespace(packet, base, "backend-display")
		require.NoError(t, err)
		namespaces = append(namespaces, key)
		require.Equal(t, base, PacketObservationScope(packet))
		prefix, known := PacketEncapsulationScope(packet)
		require.True(t, known)
		facts := base.Facts()
		facts.IPVersion = observationscope.IPv4
		expected, err := observationscope.New(facts)
		require.NoError(t, err)
		want := []byte("live-stream-v1\x00")
		for _, part := range []string{expected.LocalKey(), prefix.LocalKey()} {
			want = binary.BigEndian.AppendUint32(want, uint32(len(part)))
			want = append(want, part...)
		}
		require.Equal(t, string(want), key, "known zero index and typed physical interface cannot be overwritten")
	}
	require.NotEqual(t, namespaces[0], namespaces[1])
	facts := base.Facts()
	facts.EncapsulationKnown = false
	unavailable, err := observationscope.New(facts)
	require.NoError(t, err)
	unknown, err := LiveStreamNamespace(nil, unavailable, "backend")
	require.NoError(t, err)
	facts.EncapsulationKnown = true
	empty, err := observationscope.New(facts)
	require.NoError(t, err)
	known, err := LiveStreamNamespace(nil, empty, "backend")
	require.NoError(t, err)
	require.NotEqual(t, unknown, known)
}

func TestLiveStreamNamespaceLegacyAndFallbackIdentity(t *testing.T) {
	legacy, err := LiveStreamNamespace(nil, observationscope.Scope{}, "")
	require.NoError(t, err)
	require.Empty(t, legacy)
	first, err := LiveStreamNamespace(nil, observationscope.Scope{}, "eth0")
	require.NoError(t, err)
	second, err := LiveStreamNamespace(nil, observationscope.Scope{}, "eth1")
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	_, err = LiveStreamNamespace(nil, observationscope.Scope{}, strings.Repeat("x", observationscope.MaxIdentifierBytes+1))
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	file, err := observationscope.New(observationscope.Facts{InputFile: "capture.pcap"})
	require.NoError(t, err)
	_, err = LiveStreamNamespace(nil, file, "eth0")
	require.ErrorIs(t, err, observationscope.ErrInvalidScope)
}
