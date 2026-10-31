//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestConcurrentSealingPreservesCustodyOrderWhileReleasingProof(t *testing.T) {
	for _, destination := range []string{"sink", "memory queue"} {
		t.Run(destination, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			batches := make(chan *pipeline.PacketBatch, 2)
			config := Config{BatchSize: 1, DeferAdmission: true}
			if destination == "sink" {
				config.BatchSink = func(batch *pipeline.PacketBatch) error { batches <- batch; return nil }
			}
			m := New(config, &flowStats{}, nil, ctx, batches)
			releaseEntered, releaseFirst := make(chan struct{}), make(chan struct{})
			firstDone, secondDone := make(chan struct{}), make(chan struct{})
			released := false
			t.Cleanup(func() {
				if !released {
					close(releaseFirst)
				}
				cancel()
				<-firstDone
				<-secondDone
				m.senderWg.Wait()
				require.NoError(t, m.Close())
			})
			first := &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{LogicalSequence: 10}, ReleaseCaptureSelection: func() {
				// Owner cleanup may reenter metadata/custody admission, but does not
				// recursively seal. It must run without the packet batching mutex.
				m.batchMu.Lock()
				m.batchMu.Unlock()
				close(releaseEntered)
				<-releaseFirst
			}}
			_, err := m.AddObservedPacket(first)
			require.NoError(t, err)
			go func() { m.SendBatch(); close(firstDone) }()
			<-releaseEntered
			_, err = m.AddObservedPacket(&pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{LogicalSequence: 11}})
			require.NoError(t, err)
			secondStarted := make(chan struct{})
			go func() { close(secondStarted); m.SendBatch(); close(secondDone) }()
			<-secondStarted
			// The earlier batch has detached, and its final owner release is blocked.
			// Newer custody must not escape through either producer output path.
			select {
			case batch := <-batches:
				t.Errorf("batch %d reached %s before the preceding proof release", batch.Sequence, destination)
			case <-time.After(20 * time.Millisecond):
			}
			close(releaseFirst)
			released = true
			<-firstDone
			<-secondDone
			require.Len(t, batches, 2)
			for index := 0; index < 2; index++ {
				batch := <-batches
				require.EqualValues(t, index+1, batch.Sequence)
				require.Len(t, batch.Packets, 1)
				require.EqualValues(t, 10+index, batch.Packets[0].Source.LogicalSequence)
				require.Nil(t, batch.Packets[0].ReleaseCaptureSelection)
			}
		})
	}
}
