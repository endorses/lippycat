//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestCaptureFinalizerPrecedesTerminalProducerSeal(t *testing.T) {
	for _, sourceEnded := range []bool{false, true} {
		t.Run(map[bool]string{false: "transport cancellation", true: "source EOF"}[sourceEnded], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			buffer := capture.NewPacketBuffer(context.Background(), 1)
			defer buffer.Close()
			var finalized, released, sealed atomic.Int32
			var observedEnded atomic.Bool
			var manager *Manager
			manager = New(Config{BatchSize: 10, BatchTimeout: time.Hour, FinishCapture: func(ended bool) {
				observedEnded.Store(ended)
				finalized.Add(1)
				_, err := manager.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() { released.Add(1) }})
				require.NoError(t, err)
			}, BatchSink: func(batch *pipeline.PacketBatch) error {
				require.EqualValues(t, 1, finalized.Load())
				require.EqualValues(t, 1, released.Load())
				require.Len(t, batch.Packets, 1)
				sealed.Add(1)
				return nil
			}}, &flowStats{}, testPacketBufferProvider{buffer: buffer}, ctx, nil)
			defer func() { require.NoError(t, manager.Close()) }()
			if sourceEnded {
				buffer.Close()
			} else {
				cancel()
			}
			var wg sync.WaitGroup
			wg.Add(1)
			manager.ForwardPackets(&wg)
			wg.Wait()
			require.Equal(t, sourceEnded, observedEnded.Load())
			require.EqualValues(t, 1, finalized.Load())
			require.EqualValues(t, 1, sealed.Load())
		})
	}
}
