package capture

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineSortKeyWideLinkTypesAndVersion(t *testing.T) {
	for _, link := range []layers.LinkType{20, 276, 65535} {
		var key offlineSortKey
		require.NoError(t, key.setLinkType(link))
		got, err := key.linkType()
		require.NoError(t, err)
		require.Equal(t, link, got)
		require.Equal(t, uint32(link), binary.LittleEndian.Uint32(key[48:52]))
		for _, version := range []uint32{0, 1, 2, 4} {
			binary.LittleEndian.PutUint32(key[60:64], version)
			_, err = key.linkType()
			require.ErrorContains(t, err, "version", "old unversioned temporary keys must not be reinterpreted")
		}
	}
	var key offlineSortKey
	require.ErrorContains(t, key.setLinkType(65536), "physical link type")
	require.NoError(t, key.setLinkType(276))
	binary.LittleEndian.PutUint32(key[48:52], 65536)
	_, err := key.linkType()
	require.ErrorContains(t, err, "physical link type")
}

func wideLocatorFixture(effective, original layers.LinkType) PacketInfo {
	raw := []byte{0x45, 0, 0, 0}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 123).UTC(), CaptureLength: len(raw), Length: len(raw), InterfaceIndex: 3}
	packet := gopacket.NewPacket(raw, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().CaptureInfo = ci
	return PacketInfo{Packet: packet, LinkType: effective, SourceSequence: 7, SourceInterfaceID: 3, Provenance: &offline.PacketProvenance{
		Locator: offline.Locator{Length: uint32(len(raw))}, Derived: true, EffectiveCapture: ci, OriginalCapture: ci, OriginalLinkType: original,
		Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, InterfaceID: 3, LinkType: uint32(original), TimestampResolutionBase: 10, TimestampResolutionExponent: 9},
	}}
}

func TestOfflineLocatorKeyPreservesWideOriginalAndEffectiveLinkTypes(t *testing.T) {
	devices := offlineTestDevices(t, writeTimestampedTestPCAP(t, nil))
	for _, pair := range [][2]layers.LinkType{{276, 20}, {20, 276}, {276, 276}, {65535, 65535}} {
		info := wideLocatorFixture(pair[0], pair[1])
		key, err := encodeLocatorKey(info)
		require.NoError(t, err)
		require.NoError(t, key.validate(1))
		got, err := key.packet(info.Packet.Data(), devices)
		require.NoError(t, err)
		require.Equal(t, pair[0], got.LinkType)
		require.Equal(t, pair[0], got.Provenance.EffectiveLinkType)
		require.Equal(t, pair[1], got.Provenance.OriginalLinkType)
		require.Equal(t, uint32(pair[1]), got.Provenance.Context.LinkType)
		require.Equal(t, info.Packet.Data(), got.Packet.Data(), "storage preparation does not require a decoder for the retained link type")
	}
	for _, field := range []string{"effective", "original", "context"} {
		info := wideLocatorFixture(276, 276)
		switch field {
		case "effective":
			info.LinkType = 65536
		case "original":
			info.Provenance.OriginalLinkType = 65536
		case "context":
			info.Provenance.Context.LinkType = 65536
		}
		_, err := encodeLocatorKey(info)
		require.ErrorContains(t, err, "physical link type")
	}
	for _, offset := range []int{132, 152, 156} {
		key, err := encodeLocatorKey(wideLocatorFixture(276, 276))
		require.NoError(t, err)
		binary.LittleEndian.PutUint32(key[offset:], 65536)
		binary.LittleEndian.PutUint32(key[locatorChecksumOffset:], crc32.ChecksumIEEE(key[:locatorChecksumOffset]))
		require.ErrorContains(t, key.validate(1), "decoding context")
	}
}

func TestOfflineLocatorRejectsOldSingleByteLinkTypeFormat(t *testing.T) {
	path := writeTimestampedTestPCAP(t, []time.Time{time.Unix(100, 0)})
	storage := sortTestStorage(t, 1<<20)
	stream, err := PrepareOfflineLocatorStream(context.Background(), offlineTestDevices(t, path), "", storage, nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, stream.Close()) })
	for _, version := range []uint16{1, 2, 3, 5} {
		oldHeader := locatorHeader
		binary.LittleEndian.PutUint16(oldHeader[8:10], version)
		require.NoError(t, stream.index.Reset())
		_, err = stream.index.Write(oldHeader[:])
		require.NoError(t, err)
		err = stream.Replay(context.Background(), func(context.Context, <-chan PacketInfo) error {
			t.Fatal("old format must be rejected before creating a consumer")
			return nil
		})
		require.ErrorContains(t, err, "incompatible offline locator ordering format")
	}
}

func TestOfflineLocatorKeyDistinguishesFragmentGroupFromSingleOriginal(t *testing.T) {
	info := wideLocatorFixture(layers.LinkTypeRaw, layers.LinkTypeRaw)
	devices := offlineTestDevices(t, writeTimestampedTestPCAP(t, nil))
	group := offline.Locator{BackingID: 2, Offset: 123, Length: 186, Digest: [32]byte{99}}
	info.Provenance.Contributors = group
	key, err := encodeLocatorKey(info)
	require.NoError(t, err)
	require.NoError(t, key.validate(1))
	require.Zero(t, key.originalLocator(), "a descriptor page must never be decoded as packet bytes")
	got, err := key.packet(info.Packet.Data(), devices)
	require.NoError(t, err)
	require.Equal(t, group, got.Provenance.Contributors)
	require.Zero(t, got.Provenance.OriginalLocator)
	info.Provenance.OriginalLocator = group
	_, err = encodeLocatorKey(info)
	require.ErrorContains(t, err, "inconsistent")
	key[85] = 0
	binary.LittleEndian.PutUint32(key[locatorChecksumOffset:], crc32.ChecksumIEEE(key[:locatorChecksumOffset]))
	require.ErrorContains(t, key.validate(1), "contributor locator")
}
