//go:build all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestBPFPolicyPreflightUsesFileFramingBeforeApplicationPublication(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "source.pcap"))
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for sequence := byte(0); sequence < 3; sequence++ {
		packet := offlineRawPacket(t, sequence).Packet
		require.NoError(t, writer.WritePacket(packet.Metadata().CaptureInfo, packet.Data()))
	}
	require.NoError(t, file.Close())
	capture := huntercapture.New(huntercapture.Config{HunterID: "edge", OfflineFiles: []string{file.Name()}, BufferSize: 16}, t.Context())
	t.Cleanup(capture.Stop)
	manager := filtering.New("edge", capture, nil)
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	manager.SetApplicationFilterUpdater(af)
	rules := []*management.Filter{{Id: "capture", Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: "wlan type mgt"}}
	require.Error(t, manager.SetInitialFilters(rules), "valid wireless syntax cannot be published for an Ethernet file")
	require.Empty(t, manager.GetFilters())
	require.False(t, af.IsPolicyInitialized())
	require.Nil(t, capture.Completion())
	selected, ids, proof := af.MatchPacketWithSelectionProof(offlineRawPacket(t, 0).Packet)
	require.False(t, selected)
	require.Empty(t, ids)
	require.Empty(t, proof)

	rules[0].Pattern = "udp"
	require.NoError(t, manager.SetInitialFilters(rules))
	require.True(t, af.IsPolicyInitialized())
	require.NoError(t, capture.Start(manager.GetFilters()))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, capture.Completion().Wait(ctx))
	for sequence := uint64(0); sequence < 3; sequence++ {
		select {
		case packet := <-capture.GetPacketBuffer().Receive():
			require.Equal(t, sequence, packet.SourceSequence, "preflight must not consume an original record")
		case <-ctx.Done():
			t.Fatal("accepted capture did not retain all originals")
		}
	}
}
