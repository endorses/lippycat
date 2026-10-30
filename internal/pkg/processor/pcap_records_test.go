//go:build processor || tap || all

package processor

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func requireLargePCAPRecord(t *testing.T, path string, raw []byte, want gopacket.CaptureInfo) {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, uint32(math.MaxUint32), reader.Snaplen())
	data, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, raw, data)
	require.Equal(t, want, ci)
}

func TestRotatingAndCallWritersPreserveLargeTruncatedRecord(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 70000)
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1234, 567891).UTC(), CaptureLength: len(raw), Length: 90000}
	t.Run("rotating", func(t *testing.T) {
		config := DefaultAutoRotateConfig()
		config.Enabled, config.OutputDir = true, t.TempDir()
		writer, err := NewAutoRotatePcapWriter(config)
		require.NoError(t, err)
		require.NoError(t, writer.WritePacket(ci.Timestamp, raw, layers.LinkTypeEthernet, ci))
		require.NoError(t, writer.Close())
		paths, err := filepath.Glob(filepath.Join(config.OutputDir, "*.pcap"))
		require.NoError(t, err)
		require.Len(t, paths, 1)
		requireLargePCAPRecord(t, paths[0], raw, ci)
	})
	t.Run("per-call", func(t *testing.T) {
		directory := t.TempDir()
		writer, err := NewPcapWriterManager(&PcapWriterConfig{Enabled: true, OutputDir: directory, FilePattern: "{callid}.pcap", SyncInterval: time.Hour})
		require.NoError(t, err)
		for _, rtp := range []bool{false, true} {
			require.NoError(t, writer.WritePacket("large-call", "alice", "bob", ci.Timestamp, raw, layers.LinkTypeEthernet, rtp, ci))
		}
		require.NoError(t, writer.Close())
		for _, kind := range []string{"sip", "rtp"} {
			requireLargePCAPRecord(t, filepath.Join(directory, "large-call_"+kind+".pcap"), raw, ci)
		}
	})
}
