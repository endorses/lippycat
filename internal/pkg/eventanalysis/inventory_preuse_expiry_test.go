package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestInventoryPreuseExpiryRetiresOldConnectionEvidence(t *testing.T) {
	fixtures, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	base := time.Unix(1000, 0).UTC()
	for _, path := range []string{"captured_batch", "native", "envelope_batch"} {
		t.Run(path, func(t *testing.T) {
			r, d, sink := inventoryRuntime(t)
			t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
			r.cfg.Policy.Inventory.Retention = 10 * time.Second
			r.cfg.Connections.IdleTimeout = 10 * time.Second
			r.cfg.ExpiryInterval = time.Hour
			require.NoError(t, r.Reset())
			// Two real exchanges of the same tuple, separated by unrelated
			// traffic beyond both idle and inventory retention. The second
			// exchange must own a fresh connection/evidence generation.
			observePreusePackets(t, r, path, Source{NodeID: "edge", CaptureSource: "inventory", CaptureEpoch: "one"},
				preusePacketAt(t, fixtures[3], base),
				preusePacketAt(t, fixtures[4], base.Add(time.Second)),
				preuseUnrelatedPacket(t, base.Add(100*time.Second)),
				preusePacketAt(t, fixtures[3], base.Add(101*time.Second)),
				preusePacketAt(t, fixtures[4], base.Add(102*time.Second)))
			require.NoError(t, d.Flush(context.Background()))
			observations := inventoryEvents(sink)
			require.Len(t, observations, 6, "fresh proof must not inherit an expired connection's first timestamp or deduplication state")
			counts := map[int64]int{}
			for _, ev := range observations {
				counts[ev.Envelope().Timestamp.UnixNano()]++
			}
			require.Equal(t, 3, counts[base.UnixNano()])
			require.Equal(t, 3, counts[base.Add(101*time.Second).UnixNano()])
		})
	}
}

func TestInventoryPreuseExpiryCannotCombineBackwardBilateralTraffic(t *testing.T) {
	fixtures, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	base := time.Unix(1000, 0).UTC()
	for _, path := range []string{"captured_batch", "native", "envelope_batch"} {
		t.Run(path, func(t *testing.T) {
			r, d, sink := inventoryRuntime(t)
			t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
			r.cfg.Connections.IdleTimeout = 10 * time.Second
			r.cfg.ExpiryInterval = time.Hour
			require.NoError(t, r.Reset())
			observePreusePackets(t, r, path, Source{NodeID: "edge", CaptureSource: "inventory"},
				preusePacketAt(t, fixtures[3], base),
				preuseUnrelatedPacket(t, base.Add(100*time.Second)),
				preusePacketAt(t, fixtures[4], base.Add(time.Second)))
			r.EOF()
			require.NoError(t, d.Flush(context.Background()))
			require.Empty(t, inventoryEvents(sink))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			var exchanges []events.ConnEvent
			for _, ev := range sink.events {
				if conn, ok := ev.(events.ConnEvent); ok && (conn.Envelope().Flow.SourcePort == 40000 || conn.Envelope().Flow.DestinationPort == 40000) {
					exchanges = append(exchanges, conn)
				}
			}
			require.Len(t, exchanges, 2, "expired request and backward reply must not refresh the same connection")
			for _, conn := range exchanges {
				require.EqualValues(t, 1, conn.OriginPackets+conn.ResponsePackets)
			}
		})
	}
}
