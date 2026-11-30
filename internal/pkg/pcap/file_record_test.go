package pcap

import (
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func fileDisplay() types.PacketDisplay {
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(123, 456789).UTC(), CaptureLength: 3, Length: 999}
	return types.PacketDisplay{Timestamp: time.Unix(900, 0), RawData: []byte{1, 2, 3}, Length: 3,
		FileFacts: &types.FilePacketFacts{OriginalCapture: ci, OriginalLinkType: layers.LinkTypeNull,
			EffectiveCapture: gopacket.CaptureInfo{Timestamp: time.Unix(900, 0), CaptureLength: 3, Length: 3},
			Derived:          true, Representation: types.FilePacketOriginal}}
}

func TestFileDisplayWritersPreservePhysicalRecord(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(map[bool]string{false: "one-shot", true: "streaming"}[streaming], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "physical.pcap")
			config := Config{FilePath: path, LinkTypeKnown: true}
			var writer PcapWriter
			var err error
			if streaming {
				writer, err = NewStreamingWriter(config, nil)
			} else {
				writer, err = NewOneShotWriter(config)
			}
			require.NoError(t, err)
			packet := fileDisplay()
			// A transformed analysis view can retain its separate physical owner.
			packet.Original, err = packetview.NewOriginalRecord(packet.RawData, layers.LinkTypeNull,
				packet.FileFacts.OriginalCapture, packetview.Recipe{Version: 1})
			require.NoError(t, err)
			packet.RawData = []byte{9}
			require.NoError(t, writer.WritePacket(packet))
			require.NoError(t, writer.Close())
			f, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			r, err := pcapgo.NewReader(f)
			require.NoError(t, err)
			require.Equal(t, layers.LinkTypeNull, r.LinkType())
			raw, ci, err := r.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, []byte{1, 2, 3}, raw)
			require.Equal(t, packet.FileFacts.OriginalCapture, ci)
			_, _, err = r.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}

func TestFileDisplayWritersRefuseUnavailablePhysicalRecords(t *testing.T) {
	cases := map[string]func(*types.PacketDisplay){
		"missing":        func(p *types.PacketDisplay) { p.FileFacts.Context.TimestampMissing = true },
		"representative": func(p *types.PacketDisplay) { p.FileFacts.Representation = types.FilePacketRepresentative },
		"wide": func(p *types.PacketDisplay) {
			p.FileFacts.OriginalCapture.Timestamp = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
		},
		"negative":        func(p *types.PacketDisplay) { p.FileFacts.OriginalCapture.Timestamp = time.Unix(-1, 0) },
		"go-zero":         func(p *types.PacketDisplay) { p.FileFacts.OriginalCapture.Timestamp = time.Time{} },
		"length-mismatch": func(p *types.PacketDisplay) { p.RawData = p.RawData[:1] },
	}
	for name, change := range cases {
		for _, streaming := range []bool{false, true} {
			t.Run(name+map[bool]string{false: "/one-shot", true: "/streaming"}[streaming], func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "refused.pcap")
				config := Config{FilePath: path, LinkTypeKnown: true}
				var writer PcapWriter
				var err error
				if streaming {
					writer, err = NewStreamingWriter(config, nil)
				} else {
					writer, err = NewOneShotWriter(config)
				}
				require.NoError(t, err)
				packet := fileDisplay()
				change(&packet)
				require.Error(t, writer.WritePacket(packet))
				if streaming {
					require.Error(t, writer.WritePacket(fileDisplay()), "terminal file error refuses subsequent records")
					require.Error(t, writer.Close(), "an ignored admission error must still reach the owner")
				} else {
					require.NoError(t, writer.Close())
				}
				stat, err := os.Stat(path)
				require.NoError(t, err)
				require.Equal(t, int64(24), stat.Size(), "no record bytes are written after refusal")
			})
		}
	}
}

type blockedRecordWriter struct {
	output  io.Writer
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockedRecordWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.entered)
		<-w.release
	})
	return w.output.Write(p)
}

func TestStreamingFileRefusalDrainsAcceptedPrefix(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefix.pcap")
	writer, err := NewStreamingWriter(Config{FilePath: path, LinkTypeKnown: true}, nil)
	require.NoError(t, err)
	barrier := &blockedRecordWriter{output: writer.file, entered: make(chan struct{}), release: make(chan struct{})}
	writer.writer = pcapgo.NewWriterNanos(barrier)
	require.NoError(t, writer.WritePacket(fileDisplay()))
	<-barrier.entered
	// The first accepted record is blocked in I/O while another is queued.
	require.NoError(t, writer.WritePacket(fileDisplay()))
	invalid := fileDisplay()
	invalid.FileFacts.Context.TimestampMissing = true
	require.ErrorContains(t, writer.WritePacket(invalid), "missing physical timestamp")
	done := make(chan error, 1)
	go func() { done <- writer.Close() }()
	close(barrier.release)
	require.ErrorContains(t, <-done, "missing physical timestamp")
	require.Equal(t, 2, writer.PacketCount())
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	for range 2 {
		raw, ci, err := r.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, fileDisplay().RawData, raw)
		require.Equal(t, fileDisplay().FileFacts.OriginalCapture, ci)
	}
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func TestStreamingCloseJoinsConcurrentCallersAndRefusesLateWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "joining.pcap")
	writer, err := NewStreamingWriter(Config{FilePath: path, LinkTypeKnown: true}, nil)
	require.NoError(t, err)
	barrier := &blockedRecordWriter{output: writer.file, entered: make(chan struct{}), release: make(chan struct{})}
	writer.writer = pcapgo.NewWriterNanos(barrier)
	require.NoError(t, writer.WritePacket(fileDisplay()))
	<-barrier.entered
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- writer.Close() }()
	<-writer.ctx.Done() // Closure has atomically ended admission.
	go func() { second <- writer.Close() }()
	for range 10 {
		require.ErrorContains(t, writer.WritePacket(fileDisplay()), "writer is closed")
	}
	select {
	case err := <-second:
		t.Fatalf("concurrent Close returned before blocked I/O joined: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(barrier.release)
	require.NoError(t, <-first)
	require.NoError(t, <-second)
	require.Equal(t, 1, writer.PacketCount())
}

func TestStreamingCloseSerializesWithInFlightAdmission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "admission.pcap")
	entered, release := make(chan struct{}), make(chan struct{})
	writer, err := NewStreamingWriter(Config{FilePath: path, LinkTypeKnown: true}, func(types.PacketDisplay) bool {
		close(entered)
		<-release
		return true
	})
	require.NoError(t, err)
	admitted, closed := make(chan error, 1), make(chan error, 1)
	go func() { admitted <- writer.WritePacket(fileDisplay()) }()
	<-entered // The send has passed its closed check and is still in admission.
	go func() { closed <- writer.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close crossed an unfinished packet admission: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-admitted)
	require.NoError(t, <-closed)
	require.Equal(t, 1, writer.PacketCount(), "accepted admission must drain without a closed-channel send")
}
