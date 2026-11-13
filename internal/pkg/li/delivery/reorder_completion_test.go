//go:build li

package delivery

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReorderCompletionCoversGapDeliveryDiscardAndRefusal(t *testing.T) {
	for _, mode := range []string{"deliver", "discard_call", "discard", "stop"} {
		t.Run(mode, func(t *testing.T) {
			var completed, delivered atomic.Int32
			rb := NewCallAwareReorderBuffer(func(entry ReorderEntry) {
				delivered.Add(1)
				if entry.PDU[0] == 3 {
					require.Zero(t, completed.Load(), "completion follows actual delivery callback")
				}
			}, time.Hour)
			t.Cleanup(func() { rb.Discard(); rb.Wait() })
			require.True(t, rb.AcceptEntryX3AfterCommit(ReorderEntry{CallID: "call", Generation: 1, PDU: []byte{1}}, 1, 1, nil))
			committed := false
			require.True(t, rb.AcceptEntryX3AfterCommit(ReorderEntry{CallID: "call", Generation: 1, PDU: []byte{3}, OnComplete: func() { completed.Add(1) }}, 1, 3, func() { committed = true }))
			require.True(t, committed)
			require.Zero(t, completed.Load(), "insertion commit cannot settle queued work")
			switch mode {
			case "deliver":
				rb.DeliverCallX3("call", 1, 1, 2, []byte{2})
			case "discard_call":
				require.Equal(t, 1, rb.DiscardCall("call", 1))
			case "discard":
				rb.Discard()
			case "stop":
				rb.Stop()
				rb.Wait()
			}
			require.EqualValues(t, 1, completed.Load())
			rb.Discard()
			rb.Wait()
			require.EqualValues(t, 1, completed.Load())
		})
	}
	rb := NewCallAwareReorderBuffer(func(ReorderEntry) {}, time.Hour)
	rb.Discard()
	var completed atomic.Int32
	require.False(t, rb.AcceptEntryX3AfterCommit(ReorderEntry{PDU: []byte{1}, OnComplete: func() { completed.Add(1) }}, 1, 1, nil))
	require.EqualValues(t, 1, completed.Load())
}
