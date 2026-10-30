package pcap

import (
	"bytes"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	nativepcap "github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestDefaultWriterLargeRecordRoundTrip(t *testing.T) {
	for _, test := range []struct {
		size      int
		streaming bool
	}{{70000, false}, {2 * 1024 * 1024, false}, {70000, true}} {
		size := test.size
		t.Run(strconv.Itoa(size)+"/streaming-"+strconv.FormatBool(test.streaming), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "large.pcap")
			var writer PcapWriter
			var err error
			if test.streaming {
				writer, err = NewStreamingWriter(Config{FilePath: path}, nil)
			} else {
				writer, err = NewOneShotWriter(Config{FilePath: path})
			}
			require.NoError(t, err)
			raw := bytes.Repeat([]byte{0x5a}, size)
			timestamp := time.Unix(1234, 567891).UTC()
			require.NoError(t, writer.WritePacket(types.PacketDisplay{RawData: raw, Length: len(raw) + 123, Timestamp: timestamp}))
			require.NoError(t, writer.Close())
			file, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			require.Equal(t, uint32(math.MaxUint32), reader.Snaplen())
			data, ci, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, raw, data)
			require.Equal(t, gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(raw), Length: len(raw) + 123}, ci)
			// pcapgo preserves larger records beyond this libpcap backend's record limit.
			if size > 70000 {
				return
			}
			native, err := nativepcap.OpenOffline(path)
			require.NoError(t, err)
			defer native.Close()
			data, ci, err = native.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, raw, data)
			require.Equal(t, len(raw), ci.CaptureLength)
			require.Equal(t, len(raw)+123, ci.Length)
			require.True(t, timestamp.Equal(ci.Timestamp), "native reader must retain nanosecond capture time")
		})
	}
}

func TestCaptureInfoRejectsUnrepresentableRecords(t *testing.T) {
	for _, ci := range []gopacket.CaptureInfo{{CaptureLength: -1}, {CaptureLength: 1, Length: 0}, {CaptureLength: 2, Length: 2}} {
		require.Error(t, ValidateCaptureInfo(ci, []byte{1}, math.MaxUint32))
	}
	require.Error(t, ValidateCaptureInfo(gopacket.CaptureInfo{CaptureLength: 2, Length: 3}, []byte{1, 2}, 1))
	if strconv.IntSize == 64 {
		length := uint64(math.MaxUint32) + 1
		require.Error(t, ValidateCaptureInfo(gopacket.CaptureInfo{CaptureLength: 1, Length: int(length)}, []byte{1}, math.MaxUint32))
	}
}

func TestExplicitWriterSnaplenRejectsRecordWithoutTruncation(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(strconv.FormatBool(streaming), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bounded.pcap")
			var writer PcapWriter
			var err error
			if streaming {
				writer, err = NewStreamingWriter(Config{FilePath: path, Snaplen: 96}, nil)
			} else {
				writer, err = NewOneShotWriter(Config{FilePath: path, Snaplen: 96})
			}
			require.NoError(t, err)
			require.ErrorContains(t, writer.WritePacket(types.PacketDisplay{RawData: make([]byte, 97), Length: 100}), "snaplen")
			require.NoError(t, writer.Close())
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, int64(24), info.Size(), "rejected record must not emit a partial header or shortened body")
		})
	}
}

func TestWriterTimestampBoundsPreserveRecords(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(strconv.FormatBool(streaming), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "timestamp-bounds.pcap")
			var writer PcapWriter
			var err error
			if streaming {
				writer, err = NewStreamingWriter(Config{FilePath: path}, nil)
			} else {
				writer, err = NewOneShotWriter(Config{FilePath: path})
			}
			require.NoError(t, err)
			raw := []byte{1, 2, 3}
			for _, timestamp := range []time.Time{time.Unix(-1, 999999999), time.Unix(int64(math.MaxUint32)+1, 0), {}} {
				ci := gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(raw), Length: 9}
				require.ErrorContains(t, ValidateCaptureInfo(ci, raw, math.MaxUint32), "timestamp")
				require.ErrorContains(t, writer.WritePacket(types.PacketDisplay{Timestamp: timestamp, RawData: raw, Length: ci.Length}), "timestamp")
			}
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, int64(24), info.Size(), "rejected timestamps must not emit a record header")
			timestamps := []time.Time{time.Unix(0, 0).UTC(), time.Unix(math.MaxUint32, 999999999).UTC()}
			for _, timestamp := range timestamps {
				ci := gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(raw), Length: 9}
				require.NoError(t, ValidateCaptureInfo(ci, raw, math.MaxUint32))
				require.NoError(t, writer.WritePacket(types.PacketDisplay{Timestamp: timestamp, RawData: raw, Length: ci.Length}))
			}
			require.NoError(t, writer.Close())
			file, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			for _, timestamp := range timestamps {
				data, ci, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, raw, data)
				require.Equal(t, gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(raw), Length: 9}, ci)
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
