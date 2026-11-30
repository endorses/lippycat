//go:build hunter || all

package buffer

import (
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDiskOverflowBufferConcurrentMetricsRemainCoherent(t *testing.T) {
	buffer, err := New(Config{Dir: t.TempDir(), MaxDiskBytes: 1 << 20})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, buffer.Close()) })
	epoch := buffer.GetMetrics().CounterEpoch
	require.NotEmpty(t, epoch)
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
			if metrics.CounterEpoch != epoch || metrics.CountersSaturated {
				errors <- fmt.Errorf("unexpected disk buffer counter lifetime or overflow")
				return
			}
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

func TestDiskOverflowBufferSaturationPreservesCustodyAndOwnerLifetime(t *testing.T) {
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("record")}}}
	size := uint64(4 + proto.Size(batch))
	for _, field := range []string{"writes", "reads", "full"} {
		t.Run(field, func(t *testing.T) {
			config := Config{Dir: t.TempDir(), MaxDiskBytes: size}
			buffer, err := New(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, buffer.Close()) })
			epoch := buffer.GetMetrics().CounterEpoch
			require.NotEmpty(t, epoch)
			switch field {
			case "writes":
				buffer.totalWrites = math.MaxUint64 - 1
			case "reads":
				buffer.totalReads = math.MaxUint64 - 1
			case "full":
				buffer.totalDropped = math.MaxUint64 - 1
			}
			for pass := 1; pass <= 2; pass++ {
				require.NoError(t, buffer.Write(batch))
				require.ErrorContains(t, buffer.Write(batch), "disk buffer full")
				queued := buffer.GetMetrics()
				require.Equal(t, size, queued.CurrentBytes)
				require.EqualValues(t, 1, queued.PendingBatches)
				got, err := buffer.Read()
				require.NoError(t, err)
				require.True(t, proto.Equal(batch, got))

				metrics := buffer.GetMetrics()
				require.Equal(t, epoch, metrics.CounterEpoch)
				require.Equal(t, pass == 2, metrics.CountersSaturated)
				counts := map[string]uint64{"writes": metrics.TotalWrites, "reads": metrics.TotalReads, "full": metrics.TotalDropped}
				require.Equal(t, uint64(math.MaxUint64), counts[field])
				delete(counts, field)
				for _, total := range counts {
					require.EqualValues(t, pass, total)
				}
				require.Zero(t, metrics.CurrentBytes)
				require.Zero(t, metrics.PendingBatches)
				require.Equal(t, size, metrics.PeakBytes)
			}

			// A write after saturation still enters custody. Closing settles its
			// single packet and leaves this owner's diagnostic snapshot available.
			require.NoError(t, buffer.Write(batch))
			settlement, err := buffer.CloseWithOutcome()
			require.NoError(t, err)
			require.Equal(t, Settlement{PacketProducts: 1}, settlement)
			closed := buffer.GetMetrics()
			require.True(t, closed.CountersSaturated)
			require.Equal(t, epoch, closed.CounterEpoch)
			require.Zero(t, closed.PendingBatches)
			require.Zero(t, closed.CurrentBytes)
			next, err := New(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, next.Close()) })
			fresh := next.GetMetrics()
			require.NotEmpty(t, fresh.CounterEpoch)
			require.NotEqual(t, epoch, fresh.CounterEpoch)
			require.Equal(t, DiskBufferMetrics{CounterEpoch: fresh.CounterEpoch, MaxBytes: size}, fresh)
			require.Equal(t, closed, buffer.GetMetrics())
		})
	}
}
