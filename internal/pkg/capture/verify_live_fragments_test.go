package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestVerifyLiveFragmentScopeWithoutFileFacts(t *testing.T) {
	parts := udpFragmentFrames(t, false, 5060, bytes.Repeat([]byte{7}, 64))
	for i, frame := range parts {
		parts[i] = espCacheVLAN(t, fragmentEthernet(t, frame, false).Data(), 101)
	}
	info := verificationReplay(t, [][]byte{parts[1], parts[0]}, layers.LinkTypeEthernet, false)
	records := verificationRecords(info.FragmentOriginalRecords())
	records[1].Capture.Timestamp, records[1].TimestampKnown = time.Time{}, false
	legacyOwner, err := packetview.NewLiveFragmentOriginals(records, 7)
	require.NoError(t, err)
	_, err = DeriveLiveFragmentRecipe(legacyOwner, info.Packet.Data(), info.LinkType)
	require.ErrorContains(t, err, "no live capture owner")
	group, err := packetview.NewLiveFragmentOriginalsOnHandle(records, 7, 0)
	require.NoError(t, err)
	scope, udp, err := VerifyLiveFragmentObservation(group, info.Packet.Data(), info.LinkType, nil)
	require.NoError(t, err)
	require.NotNil(t, udp)
	packets, ipBytes, payloadBytes := udp.Counts()
	require.EqualValues(t, 2, packets)
	require.EqualValues(t, 112, ipBytes)
	require.EqualValues(t, 64, payloadBytes)
	first, last, known := udp.TimeRange()
	require.False(t, known)
	require.True(t, first.IsZero() && last.IsZero())
	tag, err := observationscope.NewVLANLayer(0x8100, 101)
	require.NoError(t, err)
	require.Equal(t, observationscope.Facts{IPVersion: observationscope.IPv4, EncapsulationKnown: true, Layers: []observationscope.Layer{tag}}, scope.Facts())
	records[1].Capture.Timestamp = time.Unix(1, 0)
	group, err = packetview.NewLiveFragmentOriginalsOnHandle(records, 7, 0)
	require.NoError(t, err)
	_, err = VerifyLiveFragmentRecipeScope(group, info.Packet.Data(), info.LinkType, nil)
	require.ErrorContains(t, err, "unavailable physical capture time must remain zero")
}

func TestVerifiedUDPFragmentPhysicalExtents(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 64)
	for _, tc := range []struct {
		name             string
		frames           func() [][]byte
		ipBytes, payload int
		source           string
	}{
		{"IPv4 consistent overlap", func() [][]byte {
			frames := udpFragmentFrames(t, false, 53, data)
			overlap := append(bytes.Clone(frames[0]), frames[1][20:28]...)
			binary.BigEndian.PutUint16(overlap[2:], uint16(len(overlap)))
			return [][]byte{frames[0], overlap, frames[1]}
		}, 164, 88, "192.0.2.1:40000"},
		{"IPv6 destination options on offset zero", func() [][]byte {
			frames := udpFragmentFrames(t, true, 53, data)
			first := withV6HopByHop(frames[0])
			first[6] = byte(layers.IPProtocolIPv6Destination)
			return [][]byte{frames[1], first}
		}, 176, 64, "[2001:db8::1]:40000"},
		{"IPv4 first fragment options", func() [][]byte {
			frames := udpFragmentFrames(t, false, 53, data)
			first := append(bytes.Clone(frames[0][:20]), 30, 4, 1, 2)
			first = append(first, frames[0][20:]...)
			first[0] = 0x46
			binary.BigEndian.PutUint16(first[2:], uint16(len(first)))
			return [][]byte{frames[1], first}
		}, 116, 64, "192.0.2.1:40000"},
		{"IPv4 UDP length excludes trailing IP bytes", func() [][]byte {
			frames := udpFragmentFrames(t, false, 53, data)
			binary.BigEndian.PutUint16(frames[0][24:], 64)
			return frames
		}, 112, 56, "192.0.2.1:40000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frames := tc.frames()
			info := verificationReplay(t, frames, layers.LinkTypeRaw, false)
			group, err := packetview.NewLiveFragmentOriginalsOnHandle(verificationRecords(info.FragmentOriginalRecords()), 3, 2)
			require.NoError(t, err)
			_, facts, err := VerifyLiveFragmentObservation(group, info.Packet.Data(), info.LinkType, nil)
			require.NoError(t, err)
			require.NotNil(t, facts)
			packets, ipBytes, payload := facts.Counts()
			require.EqualValues(t, len(frames), packets)
			require.EqualValues(t, tc.ipBytes, ipBytes)
			require.EqualValues(t, tc.payload, payload)
			require.Equal(t, netip.MustParseAddrPort(tc.source), facts.src)
			first, last, known := facts.TimeRange()
			require.True(t, known)
			require.True(t, time.Unix(301-int64(len(frames)), int64(len(frames)-1)).Equal(first))
			require.True(t, time.Unix(300, 0).Equal(last))
		})
	}
}

func TestVerifiedUDPFragmentUnknownUDPLengthRetainsOnlyTuple(t *testing.T) {
	parts := udpFragmentFrames(t, false, 53, bytes.Repeat([]byte{7}, 64))
	binary.BigEndian.PutUint16(parts[0][24:], 0)
	info := verificationReplay(t, parts, layers.LinkTypeRaw, false)
	group, err := packetview.NewLiveFragmentOriginalsOnHandle(verificationRecords(info.FragmentOriginalRecords()), 3, 2)
	require.NoError(t, err)
	_, facts, err := VerifyLiveFragmentObservation(group, info.Packet.Data(), info.LinkType, nil)
	require.NoError(t, err)
	require.NotNil(t, facts)
	require.True(t, facts.Matches(netip.MustParseAddrPort("192.0.2.1:40000"), netip.MustParseAddrPort("192.0.2.2:53")))
	packets, ipBytes, payload := facts.Counts()
	require.Zero(t, packets)
	require.Zero(t, ipBytes)
	require.Zero(t, payload)
	_, _, known := facts.TimeRange()
	require.False(t, known)
}
