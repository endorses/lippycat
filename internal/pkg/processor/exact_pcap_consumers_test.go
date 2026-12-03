//go:build processor || tap || all

package processor

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func consumerExactPCAPPacket(t *testing.T, at time.Time, missing, representative bool, link layers.LinkType) *data.CapturedPacket {
	t.Helper()
	raw := duplicateTestPacket(t)
	if link == layers.LinkTypeNull {
		raw = append([]byte{2, 0, 0, 0}, raw...)
	}
	physical := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw) + 9, InterfaceIndex: 3}
	effective := physical
	if missing {
		physical.Timestamp = time.Time{}
	}
	originalLink, representation := link, packetwire.OfflineOriginal
	if representative {
		originalLink, representation = layers.LinkTypeEthernet, packetwire.OfflineDerivedRepresentative
		physical.CaptureLength, physical.Length = 40, 70
		effective.Length = effective.CaptureLength
	}
	sidecar, err := packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{CaptureEpoch: "file-epoch", ObservationTime: at, ObservationTimeKnown: true, Representation: representation, Packet: offline.PacketProvenance{Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureBigEndian, InterfaceID: 3, LinkType: uint32(originalLink), Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9, TimestampMissing: missing}, SourcePath: "input.pcapng", OriginalCapture: physical, EffectiveCapture: effective, OriginalLinkType: originalLink, EffectiveLinkType: link, Derived: representative}})
	require.NoError(t, err)
	ci := physical
	if representative {
		ci = effective
	}
	packet := &data.CapturedPacket{Data: raw, TimestampNs: packetwire.OfflineLegacyTimestamp(ci.Timestamp), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceIndex: 3, InterfaceName: "mirror", LinkType: uint32(link), OfflineProvenance: sidecar, Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "exact-call", FromUser: "alice", ToUser: "bob"}}}
	_, err = packetwire.ValidateOfflinePacketProvenance(packet)
	require.NoError(t, err)
	return packet
}

func consumerPCAPFiles(t *testing.T, dir string) []string {
	t.Helper()
	var paths []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".pcap") {
			paths = append(paths, path)
		}
		return nil
	}))
	return paths
}

func assertConsumerPCAPRecord(t *testing.T, dir string, packet *data.CapturedPacket, at time.Time) {
	t.Helper()
	paths := consumerPCAPFiles(t, dir)
	require.Len(t, paths, 1)
	file, err := os.Open(paths[0])
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkType(packet.LinkType), reader.LinkType())
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, packet.Data, raw)
	require.True(t, ci.Timestamp.Equal(at))
	require.Equal(t, int(packet.CaptureLength), ci.CaptureLength)
	require.Equal(t, int(packet.OriginalLength), ci.Length)
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func exactPCAPProcessor(t *testing.T, mode string) (*Processor, string) {
	t.Helper()
	dir := t.TempDir()
	config := Config{ProcessorID: "exact-pcap", ListenAddr: "127.0.0.1:0", PacketDedup: packetdedup.Settings{Enabled: true, Window: time.Minute}, MediaRules: MediaRulesConfig{Sources: []MediaSourceMapping{{HunterID: "*", Interface: "mirror", Domain: 1}}}}
	if mode == "session" {
		config.PcapWriterConfig = &PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{callid}.pcap", SyncInterval: time.Hour}
	} else {
		config.AutoRotateConfig = &AutoRotateConfig{Enabled: true, OutputDir: dir, FilePattern: "capture.pcap", SyncInterval: time.Hour}
	}
	processor, err := newTestProcessor(t, config)
	require.NoError(t, err)
	return processor, dir
}

func writeExactPCAPConsumer(t *testing.T, p *Processor, mode string, packet *data.CapturedPacket) error {
	t.Helper()
	// The immutable envelope is used for dedup evidence; the supplied packet is
	// the corresponding sink carrier, including any deliberately malformed claim.
	batch := duplicateTestBatch(t, "edge", packet.Data)
	batch.Envelopes[0].LinkType = layers.LinkType(packet.LinkType)
	if mode == "session" {
		return p.writeConsumerSessionPacket(batch, 0, packet, nil)
	}
	return p.writeConsumerRotatingPacket(batch, 0, packet)
}

func TestExactPCAPSessionAndRotatingActualSinks(t *testing.T) {
	for _, mode := range []string{"session", "rotate"} {
		for _, tc := range []struct {
			name                    string
			at                      time.Time
			missing, representative bool
			link                    layers.LinkType
		}{
			{name: "known epoch", at: time.Unix(0, 0), link: layers.LinkTypeRaw},
			{name: "physical lengths", at: time.Unix(100, 123), link: layers.LinkTypeRaw},
			{name: "missing physical synthetic", at: time.Unix(200, 456), missing: true, link: layers.LinkTypeRaw},
			{name: "derived representative", at: time.Unix(300, 789), representative: true, link: layers.LinkTypeRaw},
			{name: "explicit NULL", at: time.Unix(400, 123), link: layers.LinkTypeNull},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				p, dir := exactPCAPProcessor(t, mode)
				packet := consumerExactPCAPPacket(t, tc.at, tc.missing, tc.representative, tc.link)
				before := proto.Clone(packet)
				require.NoError(t, writeExactPCAPConsumer(t, p, mode, packet))
				assertConsumerPCAPRecord(t, dir, packet, tc.at)
				if tc.link == layers.LinkTypeNull {
					require.Zero(t, p.packetDuplicates.Stats().Commits)
					require.Positive(t, p.packetDuplicates.Stats().Unsupported)
				} else {
					require.EqualValues(t, 1, p.packetDuplicates.Stats().Commits)
				}
				require.True(t, proto.Equal(before, packet))
			})
		}
	}
}

func TestExactPCAPRefusalCannotCommitDedupOrCreateProduct(t *testing.T) {
	for _, mode := range []string{"session", "rotate"} {
		for _, tc := range []struct {
			name      string
			at        time.Time
			malformed bool
		}{
			{name: "wide", at: time.Unix(1<<40, 123)},
			{name: "known Go zero", at: time.Time{}},
			{name: "malformed", at: time.Unix(100, 0), malformed: true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				p, dir := exactPCAPProcessor(t, mode)
				packet := consumerExactPCAPPacket(t, tc.at, false, false, layers.LinkTypeRaw)
				if tc.malformed {
					packet.OfflineProvenance.Version++
				}
				before := proto.Clone(packet)
				require.Error(t, writeExactPCAPConsumer(t, p, mode, packet))
				require.Empty(t, consumerPCAPFiles(t, dir))
				require.Zero(t, p.packetDuplicates.Stats().Commits)
				require.True(t, proto.Equal(before, packet))
				retry := consumerExactPCAPPacket(t, time.Unix(100, 123), false, false, layers.LinkTypeRaw)
				require.NoError(t, writeExactPCAPConsumer(t, p, mode, retry))
				require.EqualValues(t, 1, p.packetDuplicates.Stats().Commits, "same eligible raw source must commit after refused admission")
				assertConsumerPCAPRecord(t, dir, retry, time.Unix(100, 123))
			})
		}
	}
}

func TestExactPCAPMixedLinkRejectionPrecedesRotationAndCommit(t *testing.T) {
	for _, mode := range []string{"session", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			p, dir := exactPCAPProcessor(t, mode)
			packet := consumerExactPCAPPacket(t, time.Unix(100, 123), false, false, layers.LinkTypeNull)
			require.NoError(t, writeExactPCAPConsumer(t, p, mode, packet))
			commits := p.packetDuplicates.Stats().Commits
			if mode == "rotate" {
				p.autoRotatePcapWriter.config.MaxFileSize = 1
			} else {
				p.sessionOutputManager.writer.config.MaxFileSize = 1
			}
			mixed := consumerExactPCAPPacket(t, time.Unix(100, 123), false, false, layers.LinkTypeRaw)
			require.ErrorContains(t, writeExactPCAPConsumer(t, p, mode, mixed), "link type")
			require.Equal(t, commits, p.packetDuplicates.Stats().Commits)
			assertConsumerPCAPRecord(t, dir, packet, time.Unix(100, 123))
		})
	}
}

func TestPCAPSinksPreserveLiveNULLOriginal(t *testing.T) {
	raw := append([]byte{2, 0, 0, 0}, duplicateTestPacket(t)...)
	at := time.Unix(1700000000, 123)
	packet := &data.CapturedPacket{
		Data: raw, LinkType: uint32(layers.LinkTypeNull), TimestampNs: at.UnixNano(),
		CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw) + 9),
		InterfaceName: "mirror", PacketViewRecipe: &data.PacketViewRecipe{Version: packetview.Version},
		Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "live-null", FromUser: "alice", ToUser: "bob"}},
	}
	wire := &data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{packet}}
	require.NoError(t, packetwire.ValidateBatchPacketViews(wire, packetwire.OriginalPacketViewProfile))
	batch, err := source.FromProtoBatchE(wire)
	require.NoError(t, err)
	projection, err := batch.ToProcessingProtoBatchE()
	require.NoError(t, err)
	got := projection.Packets[0]
	t.Run("unified", func(t *testing.T) {
		dir := t.TempDir()
		writer, err := pcap.NewWriter(filepath.Join(dir, "unified.pcap"))
		require.NoError(t, err)
		writer.Start(t.Context())
		defer writer.Stop()
		accepted, err := (&Processor{pcapWriter: writer}).queueUnifiedPCAPPackets(batch, projection.Packets)
		require.NoError(t, err)
		require.True(t, accepted)
		require.NoError(t, writer.Flush(t.Context()))
		assertConsumerPCAPRecord(t, dir, packet, at)
	})
	t.Run("session", func(t *testing.T) {
		dir := t.TempDir()
		writer, err := NewSessionOutputManager(&PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{callid}.pcap", SyncInterval: time.Hour}, nil, nil)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, writer.Close()) })
		p := &Processor{sessionOutputManager: writer}
		require.NoError(t, p.writeConsumerSessionPacket(batch, 0, got, nil))
		assertConsumerPCAPRecord(t, dir, packet, at)
	})
	t.Run("rotate", func(t *testing.T) {
		dir := t.TempDir()
		writer, err := NewAutoRotatePcapWriter(&AutoRotateConfig{Enabled: true, OutputDir: dir, FilePattern: "capture.pcap", SyncInterval: time.Hour})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, writer.Close()) })
		p := &Processor{autoRotatePcapWriter: writer}
		require.NoError(t, p.writeConsumerRotatingPacket(batch, 0, got))
		assertConsumerPCAPRecord(t, dir, packet, at)
	})
}

func TestExactPCAPLegacyZeroFallbackRemainsEthernet(t *testing.T) {
	for _, mode := range []string{"session", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			p, dir := exactPCAPProcessor(t, mode)
			packet := &data.CapturedPacket{Data: []byte{1}, CaptureLength: 1, OriginalLength: 5, Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "legacy"}}}
			require.NoError(t, writeExactPCAPConsumer(t, p, mode, packet))
			expected := proto.Clone(packet).(*data.CapturedPacket)
			expected.LinkType = uint32(layers.LinkTypeEthernet)
			assertConsumerPCAPRecord(t, dir, expected, time.Unix(0, 0))
		})
	}
}

func TestExactPCAPFailedInitialOpenCannotSelectLink(t *testing.T) {
	for _, mode := range []string{"session", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			p, dir := exactPCAPProcessor(t, mode)
			require.NoError(t, os.Remove(dir))
			failed := consumerExactPCAPPacket(t, time.Unix(100, 123), false, false, layers.LinkTypeNull)
			require.Error(t, writeExactPCAPConsumer(t, p, mode, failed))
			require.Zero(t, p.packetDuplicates.Stats().Commits)
			require.NoError(t, os.Mkdir(dir, 0700))
			retry := consumerExactPCAPPacket(t, time.Unix(100, 123), false, false, layers.LinkTypeRaw)
			require.NoError(t, writeExactPCAPConsumer(t, p, mode, retry))
			assertConsumerPCAPRecord(t, dir, retry, time.Unix(100, 123))
			require.EqualValues(t, 1, p.packetDuplicates.Stats().Commits)
		})
	}
}
