package pcapsink

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestSinkWritesPhysicalOriginalInsteadOfAnalysisView(t *testing.T) {
	physical := []byte{1, 2, 3, 4}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 789).UTC(), CaptureLength: 4, Length: 40}
	original, err := packetview.NewOriginalRecord(physical, layers.LinkTypeLinuxSLL2, ci, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "original.pcap")
	sink, err := New(path)
	require.NoError(t, err)
	result := sink.HandlePacket(t.Context(), &pipeline.PacketEnvelope{Original: original, Data: []byte{9}, CaptureLength: 1, OriginalLength: 1, LinkType: layers.LinkTypeRaw, CaptureTime: time.Unix(999, 0)})
	require.NoError(t, result.Err)
	require.Equal(t, pipeline.OutcomeAccepted, result.Outcome)
	require.NoError(t, sink.Close(t.Context()))
	f, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeLinuxSLL2, reader.LinkType())
	got, info, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, physical, got)
	require.Equal(t, ci.Timestamp, info.Timestamp)
	require.Equal(t, ci.CaptureLength, info.CaptureLength)
	require.Equal(t, ci.Length, info.Length)
}
