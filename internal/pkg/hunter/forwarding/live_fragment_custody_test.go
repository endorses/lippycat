//go:build hunter || all

package forwarding

import (
	"testing"

	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestReliableLiveFragmentsSealOnlyCurrentIndependentSelection(t *testing.T) {
	generation := uint64(6)
	pool := payloadbudget.New(1 << 20)
	stats := hunterstats.New()
	var stored []*pipeline.PacketBatch
	producer, err := NewChecked(Config{HunterID: "edge", BatchSize: 8, PreserveLiveFragmentOriginals: true, ForwardingPayloadPool: pool,
		LiveFragmentPolicyCurrent: func(candidate uint64) bool { return candidate == generation },
		ValidateRemoteMedia:       func(*pipeline.PacketEnvelope, [32]byte) ([]string, bool) { return []string{"inherited"}, true },
		BatchSink: func(batch *pipeline.PacketBatch) error {
			stored = append(stored, batch)
			require.NotZero(t, pool.Snapshot().Bytes)
			return nil
		}}, stats, nil, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, producer.Close()) })
	producer.SetApplicationFilter(&revalidationFilter{})
	packet := func(label byte, direct bool) *pipeline.PacketEnvelope {
		frame := []byte{label}
		group, err := packetview.NewLiveFragmentOriginalsOnHandle([]packetview.FragmentRecord{{Data: frame, Capture: gopacket.CaptureInfo{CaptureLength: 1, Length: 1}, LinkType: layers.LinkTypeRaw}}, generation, 0)
		require.NoError(t, err)
		proof := &pipeline.LocalSelectionProof{RemoteMedia: [32]byte{3}}
		if direct {
			proof.Direct = pipeline.SelectionTokenSet{"surviving": {2}}
		}
		return &pipeline.PacketEnvelope{Data: frame, FragmentOriginals: group, LocalSelection: proof}
	}
	stale := packet(1, true)
	require.False(t, producer.AddPacketToBatch(stale))
	generation++
	independent := packet(2, true)
	inherited := packet(3, false)
	require.False(t, producer.AddPacketToBatch(independent))
	require.False(t, producer.AddPacketToBatch(inherited))
	producer.SendBatch()
	require.Len(t, stored, 1)
	require.Len(t, stored[0].Packets, 1)
	admitted := stored[0].Packets[0]
	require.Same(t, independent, admitted)
	require.Equal(t, []string{"surviving"}, admitted.MatchedFilterIDs)
	require.Equal(t, admitted.MatchedFilterIDs, admitted.DirectMatchedFilterIDs)
	require.Empty(t, admitted.InheritedMatchedFilterIDs)
	require.Equal(t, generation, admitted.FragmentOriginals.PhysicalPolicyGeneration())
	require.EqualValues(t, 2, stats.GetDropped())
	require.Zero(t, pool.Snapshot().Bytes)
	producer.SendBatch()
	require.Len(t, stored, 1)
	require.EqualValues(t, 2, stats.GetDropped())
}
