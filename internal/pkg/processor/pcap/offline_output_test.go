package pcap

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func exactOutputPacket(t *testing.T, at time.Time, missing, representative bool, link layers.LinkType) *data.CapturedPacket {
	t.Helper()
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	if link == layers.LinkTypeNull {
		raw = append([]byte{2, 0, 0, 0}, raw...)
	}
	physical := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw) + 9, InterfaceIndex: 3}
	effective := physical
	if missing {
		physical.Timestamp = time.Time{}
	}
	originalLink := link
	representation := packetwire.OfflineOriginal
	if representative {
		representation = packetwire.OfflineDerivedRepresentative
		physical.CaptureLength, physical.Length = 40, 70
		originalLink = layers.LinkTypeEthernet
		effective.Length = effective.CaptureLength
	}
	sidecar, err := packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{CaptureEpoch: "file-epoch", ObservationTime: at, ObservationTimeKnown: true, Representation: representation, Packet: offline.PacketProvenance{
		Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, SectionID: 2, InterfaceID: 3, LinkType: uint32(originalLink), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampMissing: missing}, SourcePath: "input.pcapng", SourceIndex: 2, PhysicalOrdinal: 7, LogicalSequence: 8, OriginalCapture: physical, EffectiveCapture: effective, OriginalLinkType: originalLink, EffectiveLinkType: link, Derived: representative}})
	require.NoError(t, err)
	ci := physical
	if representative {
		ci = effective
	}
	packet := &data.CapturedPacket{Data: raw, TimestampNs: packetwire.OfflineLegacyTimestamp(ci.Timestamp), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceIndex: uint32(ci.InterfaceIndex), LinkType: uint32(link), OfflineProvenance: sidecar}
	_, err = packetwire.ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
	return packet
}

func TestUnifiedPCAPExactOfflineCaptureAtActualSink(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		at                      time.Time
		missing, representative bool
		link                    layers.LinkType
	}{
		{name: "known Unix epoch", at: time.Unix(0, 0), link: layers.LinkTypeRaw},
		{name: "physical timestamp and wire length", at: time.Unix(100, 123), link: layers.LinkTypeRaw},
		{name: "missing physical uses synthetic effective", at: time.Unix(200, 456), missing: true, link: layers.LinkTypeRaw},
		{name: "derived representative uses effective bytes", at: time.Unix(300, 789), representative: true, link: layers.LinkTypeRaw},
		{name: "explicit NULL is zero", at: time.Unix(400, 123), link: layers.LinkTypeNull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "exact.pcap")
			writer, err := NewWriter(path)
			require.NoError(t, err)
			writer.Start(t.Context())
			defer writer.Stop()
			packet := exactOutputPacket(t, tc.at, tc.missing, tc.representative, tc.link)
			before := proto.Clone(packet)
			require.True(t, writer.QueuePackets([]*data.CapturedPacket{packet}))
			require.NoError(t, writer.Flush(t.Context()))
			file, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			require.Equal(t, tc.link, reader.LinkType())
			raw, ci, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, packet.Data, raw)
			require.True(t, ci.Timestamp.Equal(tc.at))
			require.Equal(t, int(packet.CaptureLength), ci.CaptureLength)
			require.Equal(t, int(packet.OriginalLength), ci.Length)
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
			require.True(t, proto.Equal(before, packet), "output cannot rewrite the sidecar or borrowed bytes")
		})
	}
}

func TestUnifiedPCAPRejectsUnrepresentableOrMalformedBeforeQueue(t *testing.T) {
	for _, tc := range []struct {
		name      string
		at        time.Time
		malformed bool
	}{
		{name: "wide positive", at: time.Unix(1<<40, 1)},
		{name: "known Go zero", at: time.Time{}},
		{name: "malformed sidecar", at: time.Unix(100, 0), malformed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rejected.pcap")
			writer, err := NewWriter(path)
			require.NoError(t, err)
			writer.Start(t.Context())
			defer writer.Stop()
			packet := exactOutputPacket(t, tc.at, false, false, layers.LinkTypeRaw)
			if tc.malformed {
				packet.OfflineProvenance.Version++
			}
			before := proto.Clone(packet)
			require.False(t, writer.QueuePackets([]*data.CapturedPacket{packet}))
			require.Zero(t, writer.QueueDepth())
			require.NoError(t, writer.Flush(t.Context()))
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Zero(t, info.Size(), "refusal cannot even publish a PCAP header")
			require.True(t, proto.Equal(before, packet))
		})
	}
}

func TestUnifiedPCAPMixedExactLinksRefusedAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "links.pcap")
	writer, err := NewWriter(path)
	require.NoError(t, err)
	writer.Start(t.Context())
	defer writer.Stop()
	null := exactOutputPacket(t, time.Unix(100, 0), false, false, layers.LinkTypeNull)
	raw := exactOutputPacket(t, time.Unix(100, 0), false, false, layers.LinkTypeRaw)
	require.False(t, writer.QueuePackets([]*data.CapturedPacket{null, raw}))
	require.NoError(t, writer.Flush(t.Context()))
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Zero(t, info.Size())
	require.True(t, writer.QueuePackets([]*data.CapturedPacket{raw}))
	require.False(t, writer.QueuePackets([]*data.CapturedPacket{null}), "queued header ownership must reject a different exact link before write completion")
	require.NoError(t, writer.Flush(t.Context()))
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeRaw, reader.LinkType())
	got, _, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, raw.Data, got)
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func TestUnifiedPCAPLegacyZeroRetainsEpochAndEthernetFallback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.pcap")
	writer, err := NewWriter(path)
	require.NoError(t, err)
	writer.Start(t.Context())
	defer writer.Stop()
	require.True(t, writer.QueuePackets([]*data.CapturedPacket{{Data: []byte{1}, CaptureLength: 1, OriginalLength: 5}}))
	require.NoError(t, writer.Flush(t.Context()))
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, []byte{1}, raw)
	require.True(t, ci.Timestamp.Equal(time.Unix(0, 0)))
	require.Equal(t, 5, ci.Length)
}

func TestUnifiedPCAPInvalidLegacyCannotSelectQueuedExactHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "header.pcap")
	writer, err := NewWriter(path)
	require.NoError(t, err)
	writer.Start(t.Context())
	defer writer.Stop()
	// The first legacy record is accepted by the async queue but cannot create
	// a header. The next valid legacy record owns the actual Raw-IP header.
	invalid := &data.CapturedPacket{Data: []byte{1}, CaptureLength: 2, OriginalLength: 2, LinkType: uint32(layers.LinkTypeEthernet)}
	raw := exactOutputPacket(t, time.Unix(100, 0), false, false, layers.LinkTypeRaw)
	legacy := proto.Clone(raw).(*data.CapturedPacket)
	legacy.OfflineProvenance = nil
	require.True(t, writer.QueuePackets([]*data.CapturedPacket{invalid, legacy}))
	ether := proto.Clone(raw).(*data.CapturedPacket)
	ether.LinkType = uint32(layers.LinkTypeEthernet)
	ether.OfflineProvenance.OriginalLinkType = uint32(layers.LinkTypeEthernet)
	ether.OfflineProvenance.EffectiveLinkType = uint32(layers.LinkTypeEthernet)
	ether.OfflineProvenance.Context.LinkType = uint32(layers.LinkTypeEthernet)
	require.False(t, writer.QueuePackets([]*data.CapturedPacket{ether}), "rejected legacy header cannot authorize later exact output")
	require.True(t, writer.QueuePackets([]*data.CapturedPacket{raw}))
	require.ErrorContains(t, writer.Flush(t.Context()), "write errors")
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeRaw, reader.LinkType())
	for range 2 {
		_, _, err = reader.ReadPacketData()
		require.NoError(t, err)
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
