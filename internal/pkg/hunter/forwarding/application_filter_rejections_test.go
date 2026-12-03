//go:build hunter || all

package forwarding

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type scriptedApplicationFilter struct{ calls int }

func (f *scriptedApplicationFilter) MatchPacket(gopacket.Packet) bool {
	f.calls++
	return f.calls != 2
}

func (f *scriptedApplicationFilter) MatchPacketWithIDs(pkt gopacket.Packet) (bool, []string) {
	return f.MatchPacket(pkt), nil
}

func (f *scriptedApplicationFilter) MatchPacketWithSelectionProof(pkt gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	if !f.MatchPacket(pkt) {
		return false, nil, nil
	}
	return true, []string{"filter"}, capturepolicy.FilterSelectionProof{"filter": {1}}
}

func (*scriptedApplicationFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	return proof["filter"] == ([32]byte{1}), []string{"filter"}
}

func (f *scriptedApplicationFilter) CurrentLocalSelection(proof *pipeline.LocalSelectionProof) (bool, []string, []string) {
	matched, ids := f.CurrentSelection(capturepolicy.FilterSelectionProof(proof.Direct))
	return matched, ids, nil
}

type bufferingApplicationProcessor struct{}

func (bufferingApplicationProcessor) ProcessPacket(capture.PacketInfo) bool { return false }

func TestApplicationFilterRejectionAtFinalHunterVerdict(t *testing.T) {
	for _, custom := range []bool{false, true} {
		s := hunterstats.New()
		buffer := capture.NewPacketBuffer(t.Context(), 8)
		t.Cleanup(buffer.Close)
		var sealed []*pipeline.PacketBatch
		config := Config{BatchSize: 1, BatchTimeout: time.Hour,
			BatchSink: func(batch *pipeline.PacketBatch) error {
				sealed = append(sealed, batch)
				return nil
			},
		}
		m := New(config, s, testPacketBufferProvider{buffer}, t.Context(), nil)
		t.Cleanup(func() { require.NoError(t, m.Close()) })
		filter := &scriptedApplicationFilter{}
		m.SetApplicationFilter(filter)
		if custom {
			m.SetPacketProcessor(bufferingApplicationProcessor{})
		}
		require.Nil(t, s.ToProto(0).ApplicationFilterRejectedPacketProducts)
		for range 3 {
			require.True(t, buffer.Send(sipPacketInfo(t)))
		}
		buffer.CloseInputs()
		var wg sync.WaitGroup
		wg.Add(1)
		m.ForwardPackets(&wg)
		status := s.ToProto(0)
		require.Zero(t, status.PacketsDropped)
		require.Zero(t, status.GetSelectionRevalidationRejectedPacketProducts())
		if custom {
			require.Zero(t, filter.calls)
			require.Empty(t, sealed)
			require.Nil(t, status.ApplicationFilterRejectedPacketProducts)
			continue
		}
		require.Equal(t, 3, filter.calls)
		require.Len(t, sealed, 2)
		require.Equal(t, proto.Uint64(1), status.ApplicationFilterRejectedPacketProducts)
		require.Equal(t, status.CounterEpoch, sealed[1].Stats.CounterEpoch)
		for i, b := range sealed {
			require.True(t, b.Stats.ApplicationFilterRejectedPacketProductsKnown)
			require.EqualValues(t, i, b.Stats.ApplicationFilterRejectedPacketProducts)
		}
	}
}
