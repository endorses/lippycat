//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestSelectionReservationReleasedAtTerminalProducerBoundary(t *testing.T) {
	for _, outcome := range []string{"accepted", "selection withdrawn", "capture rejected", "sink failure", "close"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var released, sinkCalls atomic.Int32
			current := true
			m := New(Config{BatchSize: 10, BatchSink: func(batch *pipeline.PacketBatch) error {
				require.EqualValues(t, 1, released.Load(), "reservation must end before external custody")
				for _, packet := range batch.Packets {
					require.Nil(t, packet.CurrentCaptureSelection)
					require.Nil(t, packet.ReleaseCaptureSelection)
				}
				sinkCalls.Add(1)
				if outcome == "sink failure" {
					return errors.New("retention unavailable")
				}
				return nil
			}}, &flowStats{}, nil, ctx, nil)
			defer func() { require.NoError(t, m.Close()) }()
			env := &pipeline.PacketEnvelope{CurrentCaptureSelection: func() bool { return current }}
			env.ReleaseCaptureSelection = func() {
				// Reentry proves terminal callbacks do not run under the batching lock.
				m.batchMu.Lock()
				m.batchMu.Unlock()
				released.Add(1)
			}
			if outcome == "capture rejected" {
				m.config.RequireCaptureProvenance = true
			}
			_, err := m.AddObservedPacket(env)
			if outcome == "capture rejected" {
				require.ErrorIs(t, err, ErrCaptureProvenance)
				require.EqualValues(t, 1, released.Load())
			} else {
				require.NoError(t, err)
				require.Zero(t, released.Load(), "queued proof stays owned")
				if outcome == "selection withdrawn" {
					current = false
				}
				if outcome == "close" {
					require.NoError(t, m.Close())
				} else {
					m.SendBatch()
				}
			}
			require.EqualValues(t, 1, released.Load())
			m.SendBatch()
			env.ReleaseLocalSelection()
			require.EqualValues(t, 1, released.Load(), "release is idempotent")
			if outcome == "accepted" || outcome == "sink failure" {
				require.EqualValues(t, 1, sinkCalls.Load())
			} else {
				require.Zero(t, sinkCalls.Load())
			}
		})
	}
}

func TestClosedProducerRejectsLateSelectionOwnership(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := New(Config{BatchSize: 10}, &flowStats{}, nil, ctx, nil)
	require.NoError(t, m.Close())
	var released atomic.Int32
	packet := func() *pipeline.PacketEnvelope {
		return &pipeline.PacketEnvelope{ReleaseCaptureSelection: func() { released.Add(1) }}
	}
	_, err := m.AddObservedPacket(packet())
	require.ErrorIs(t, err, ErrCaptureProvenance)
	require.False(t, m.AddPacketToBatch(packet()))
	require.EqualValues(t, 2, released.Load())
	m.SendBatch()
	require.EqualValues(t, 2, released.Load())
}
