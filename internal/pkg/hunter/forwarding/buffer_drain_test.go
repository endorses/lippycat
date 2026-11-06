//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestForwardPacketsDrainMarkerBypassesPacketProcessingBoundary(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	buffer := capture.NewPacketBuffer(ctx, 4)
	collector := &flowStats{}
	manager := New(Config{BatchSize: 1, BatchTimeout: time.Hour}, collector, testPacketBufferProvider{buffer}, ctx, nil)
	manager.processingMu.Lock()
	var workers sync.WaitGroup
	workers.Add(1)
	go manager.ForwardPackets(&workers)
	t.Cleanup(func() {
		cancel()
		workers.Wait()
		buffer.Close()
		require.NoError(t, manager.Close())
	})
	defer manager.processingMu.Unlock()
	drainCtx, drainCancel := context.WithTimeout(ctx, time.Second)
	defer drainCancel()
	require.NoError(t, buffer.Drain(drainCtx), "control marker must be handled before packet-derived processing locks")
	require.Zero(t, collector.GetDropped())
	require.Zero(t, collector.forwarded.Load())
}
