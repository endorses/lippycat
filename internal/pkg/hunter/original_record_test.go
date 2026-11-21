//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/stretchr/testify/require"
)

func TestHunterCountsOriginalRecordsBeforePacketOrEventDequeue(t *testing.T) {
	for _, mode := range []string{"packets", "events"} {
		t.Run(mode, func(t *testing.T) {
			const records = 128
			h, err := New(Config{HunterID: "source-count", ProcessorAddr: "127.0.0.1:1", BufferSize: 2, ForwardMode: mode, NoFilterPolicy: "allow", EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), CaptureInterfaces: terminalConnectionCapture(t, records), Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: time.Second, RetryMax: time.Second}})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- h.Start(ctx) }()
			t.Cleanup(func() {
				cancel()
				select {
				case err := <-done:
					require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery, "this fixture never establishes an accepted transport")
					require.ErrorIs(t, err, forwarding.ErrDeliveryIncomplete)
					var outcome *huntershutdown.Error
					require.ErrorAs(t, err, &outcome)
					require.True(t, outcome.OwnerJoined)
					require.NoError(t, h.terminalError())
					require.EqualValues(t, records, h.statsCollector.GetCaptured())
					require.Zero(t, h.statsCollector.GetMatched())
					require.Zero(t, h.statsCollector.GetForwarded())
				case <-time.After(5 * time.Second):
					t.Error("hunter did not join")
				}
				require.NoError(t, h.Close())
			})
			require.Eventually(t, func() bool { return h.statsCollector.GetCaptured() == records }, 5*time.Second, time.Millisecond)
			require.Positive(t, h.captureManager.GetPacketBuffer().Snapshot().RegularDropped, "source records count even when queue admission fails before a processor connects")
			require.EqualValues(t, records, h.statsCollector.ToProto(0).PacketsCaptured)
			require.Zero(t, h.statsCollector.GetMatched(), "no consumer can select queued data before negotiation")
			require.Zero(t, h.statsCollector.GetForwarded())
			if mode == "events" {
				// A synthetic delivery attempt is not another backend observation.
				h.analyzeEventPacket(mailForwardingPacket(t))
				require.EqualValues(t, records, h.statsCollector.GetCaptured())
			}
		})
	}
}
