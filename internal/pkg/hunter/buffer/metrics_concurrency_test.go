//go:build hunter || all

package buffer

import (
	"fmt"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func TestDiskOverflowBufferConcurrentMetricsRemainCoherent(t *testing.T) {
	buffer, err := New(Config{Dir: t.TempDir(), MaxDiskBytes: 1 << 20})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, buffer.Close()) })
	const batches = 128
	committed := make(chan struct{}, batches)
	finished := make(chan struct{})
	metricsStarted := make(chan struct{})
	errors := make(chan error, 3)
	var workers sync.WaitGroup
	workers.Add(3)
	go func() {
		defer workers.Done()
		defer close(committed)
		<-metricsStarted
		for sequence := uint64(1); sequence <= batches; sequence++ {
			batch := &data.PacketBatch{Sequence: sequence, Packets: []*data.CapturedPacket{{Data: []byte("retained packet")}}}
			if err := buffer.Write(batch); err != nil {
				errors <- err
				return
			}
			committed <- struct{}{}
		}
	}()
	go func() {
		defer workers.Done()
		defer close(finished)
		sequence := uint64(1)
		for range committed {
			batch, err := buffer.Read()
			if err != nil {
				errors <- err
				return
			}
			if batch == nil || batch.Sequence != sequence {
				errors <- fmt.Errorf("disk buffer did not preserve FIFO sequence %d", sequence)
				return
			}
			sequence++
		}
	}()
	go func() {
		defer workers.Done()
		buffer.GetMetrics()
		close(metricsStarted)
		for {
			metrics := buffer.GetMetrics()
			if metrics.TotalReads > metrics.TotalWrites || metrics.PendingBatches > batches || metrics.PendingBatches != metrics.TotalWrites-metrics.TotalReads {
				errors <- fmt.Errorf("incoherent disk buffer sequences: writes=%d reads=%d pending=%d", metrics.TotalWrites, metrics.TotalReads, metrics.PendingBatches)
				return
			}
			if metrics.CurrentBytes > metrics.MaxBytes || metrics.PeakBytes > metrics.MaxBytes {
				errors <- fmt.Errorf("disk buffer byte accounting exceeds configured limit")
				return
			}
			select {
			case <-finished:
				return
			default:
			}
		}
	}()
	workers.Wait()
	close(errors)
	for err := range errors {
		require.NoError(t, err)
	}
	metrics := buffer.GetMetrics()
	require.EqualValues(t, batches, metrics.TotalWrites)
	require.EqualValues(t, batches, metrics.TotalReads)
	require.Zero(t, metrics.PendingBatches)
	require.Zero(t, metrics.CurrentBytes)
	require.Zero(t, metrics.TotalDropped)
}
