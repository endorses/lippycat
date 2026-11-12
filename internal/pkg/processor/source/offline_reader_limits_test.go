package source

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestLocalReaderLimitDrainsAcceptedPrefixAndOwnsConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bounded.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	first := finiteLocalFrame(t, 1)
	second := append(finiteLocalFrame(t, 2), make([]byte, 100)...)
	for _, frame := range [][]byte{first, second} {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, file.Close())
	limits := capture.DefaultOfflineReaderLimits()
	limits.MaxPacketBytes = uint64(len(first))
	source, err := NewLocalSourceChecked(LocalSourceConfig{OfflineFiles: []string{path}, OfflineReaderLimits: &limits, BatchSize: 1})
	require.NoError(t, err)
	limits.MaxPacketBytes = 1 // Caller mutation cannot change a running reader.
	_, done := finiteLocalStart(t, source)
	batches := finiteLocalCollect(t, source)
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Envelopes, 1)
	require.Equal(t, first, batches[0].Envelopes[0].Original.Data())
	require.Error(t, finiteLocalResult(t, done), "the oversized later record must remain an explicit source fault")
	require.Equal(t, uint64(1), source.Stats().PacketsCaptured)
}

func TestLocalReaderArgumentLimitIsIndependentOfLegacyMergeLimit(t *testing.T) {
	path := finiteLocalFile(t, false)
	paths := make([]string, capture.MaxOfflineSources+1)
	for index := range paths {
		paths[index] = path
	}
	limits := capture.DefaultOfflineReaderLimits()
	s, err := NewLocalSourceChecked(LocalSourceConfig{OfflineFiles: paths, OfflineReaderLimits: &limits})
	require.NoError(t, err)
	_, done := finiteLocalStart(t, s)
	require.Empty(t, finiteLocalCollect(t, s))
	require.NoError(t, finiteLocalResult(t, done))
	limits.MaxFiles = uint32(len(paths) - 1)
	s, err = NewLocalSourceChecked(LocalSourceConfig{OfflineFiles: paths, OfflineReaderLimits: &limits})
	require.Nil(t, s)
	require.ErrorContains(t, err, "at most 64")
}

func TestLocalInvalidReaderLimitsRejectBeforeAllocation(t *testing.T) {
	limits := capture.DefaultOfflineReaderLimits()
	_, err := NewLocalSourceChecked(LocalSourceConfig{OfflineReaderLimits: &limits})
	require.ErrorContains(t, err, "require offline files")
	limits.MaxPacketBytes = limits.MaxRecordBytes
	_, err = NewLocalSourceChecked(LocalSourceConfig{OfflineFiles: []string{"not-opened"}, OfflineReaderLimits: &limits})
	require.ErrorContains(t, err, "max_packet_bytes + 16")
}
