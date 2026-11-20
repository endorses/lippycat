//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type noRematchSelectionFilter struct{}

func (noRematchSelectionFilter) MatchPacket(gopacket.Packet) bool {
	panic("queued originals must not be rematched")
}
func (noRematchSelectionFilter) MatchPacketWithIDs(gopacket.Packet) (bool, []string) {
	panic("queued IDs must not become selection evidence")
}
func (noRematchSelectionFilter) CurrentLocalSelection(*pipeline.LocalSelectionProof) (bool, []string, []string) {
	panic("missing evidence must not be reconstructed")
}

func TestLegacyOrdinaryQueueClaimsCannotAcquireSelection(t *testing.T) {
	for _, disk := range []bool{false, true} {
		t.Run(map[bool]string{false: "memory", true: "disk"}[disk], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := stats.New()
			queue := make(chan *pipeline.PacketBatch, 1)
			cfg := Config{BatchSize: 1, DeferAdmission: true}
			if disk {
				cfg.DiskBufferEnabled = true
				cfg.DiskBufferDir = t.TempDir()
				cfg.DiskBufferMaxSize = 1 << 20
			}
			manager := New(cfg, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
			manager.SetApplicationFilter(noRematchSelectionFilter{})
			stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
			manager.SetStream(stream)
			if disk {
				require.NoError(t, manager.diskBuffer.Write(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, MatchedFilterIds: []string{"current-id"}}}}))
			} else {
				queue <- &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{Data: []byte{1}, MatchedFilterIDs: []string{"current-id"}}}}
			}
			manager.ReleaseAdmission()
			require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, time.Second, time.Millisecond)
			require.Empty(t, stream.sent)
			require.Zero(t, collector.GetForwarded())
			require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts(), "missing legacy typed proof is not deliberate revalidation")
		})
	}
}
