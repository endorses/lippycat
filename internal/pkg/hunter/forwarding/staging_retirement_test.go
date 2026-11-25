//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestProducerStagingCoversDetachedSinkReleaseAndClose(t *testing.T) {
	for _, stage := range []string{"batch sink", "selection release", "filtered selection release", "close release"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			collector := stats.New()
			pool := payloadbudget.New(1024)
			entered, release, joined := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			completed := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			sink := func(*pipeline.PacketBatch) error { return nil }
			if stage == "batch sink" {
				sink = func(*pipeline.PacketBatch) error { close(entered); <-release; return nil }
			}
			manager := New(Config{BatchSize: 2, BatchSink: sink, ForwardingPayloadPool: pool}, collector, nil, ctx, make(chan *pipeline.PacketBatch, 1))
			t.Cleanup(func() { unblock(); manager.Wait(); require.NoError(t, manager.Close()) })
			envelope := packet()
			if stage != "batch sink" {
				envelope.ReleaseCaptureSelection = func() { close(entered); <-release }
			}
			if stage == "filtered selection release" {
				envelope.CurrentCaptureSelection = func() bool { return false }
			}
			require.False(t, manager.AddPacketToBatch(envelope))
			before := pool.ReservationSnapshot().ReservedBytes
			require.Positive(t, before)
			go func() {
				defer close(completed)
				if stage == "close release" {
					joined <- manager.Close()
				} else {
					manager.SendBatch()
					joined <- nil
				}
			}()
			t.Cleanup(func() { unblock(); <-completed })
			<-entered
			holding := holdingRole(collector.HoldingRegistry(), 1)
			require.NotNil(t, holding)
			require.Positive(t, holding.PacketProducts, "detached batch is still owned while a real release/sink is blocked")
			if stage != "filtered selection release" {
				require.Equal(t, before, pool.ReservationSnapshot().ReservedBytes)
			}
			select {
			case <-joined:
				t.Fatal("owner completed while blocked")
			default:
			}
			unblock()
			require.NoError(t, <-joined)
			require.Zero(t, pool.ReservationSnapshot().ReservedBytes)
			after := holdingRole(collector.HoldingRegistry(), 1)
			if stage == "close release" {
				require.Nil(t, after)
			} else {
				require.NotNil(t, after)
				require.Zero(t, after.PacketProducts)
				require.Zero(t, after.BatchSlots)
				require.EqualValues(t, 1, after.ActiveOwners)
			}
			require.NoError(t, manager.Close())
			require.Nil(t, holdingRole(collector.HoldingRegistry(), 1))
		})
	}
}
