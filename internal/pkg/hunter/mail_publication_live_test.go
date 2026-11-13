//go:build hunter || all

package hunter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestNativeMailIndependentOriginalPublishesBeforeFurtherInputOrEOF(t *testing.T) {
	originals, _ := nativeSharedMailOriginals(t, []string{"selected"})
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS,
		Pattern: originals[0].Packet.NetworkLayer().NetworkFlow().Src().String(), Enabled: true}
	h := newNativeSharedMailHarnessBatch(t, []*management.Filter{ip}, nil, 1, "all")
	h.feed(t, originals[:1]) // A captured SYN needs no application-message completion.
	select {
	case batch := <-h.batches:
		require.Len(t, batch.Packets, 1)
		assertNativeSharedOriginalFacts(t, originals, batch.Packets)
		require.Zero(t, batch.Packets[0].Source.LogicalSequence)
		require.Equal(t, []string{"ip"}, batch.Packets[0].DirectMatchedFilterIDs)
	case <-time.After(3 * time.Second):
		t.Fatal("independently selected original waited for unrelated input or EOF")
	}
	require.NoError(t, h.processor.FinishCapture(t.Context()))
	require.Eventually(t, func() bool { return h.processor.GetBufferStats().ActiveBuffers == 0 }, 3*time.Second, time.Millisecond)
	h.manager.SendBatch()
	require.Empty(t, h.batches, "reader EOF cannot publish the independent original twice")
	require.Zero(t, h.processor.GetBufferStats().RetainedBytes)
	require.Zero(t, h.processor.GetBufferStats().TotalPackets)
}
