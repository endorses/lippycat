//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

type drainBoundaryProcessor struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (p *drainBoundaryProcessor) ProcessPacket(capture.PacketInfo) bool {
	p.calls.Add(1)
	p.entered <- struct{}{}
	<-p.release
	return false
}

func TestEventBufferDrainWaitsForSynchronousConsumer(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	processor := &drainBoundaryProcessor{entered: make(chan struct{}, 2), release: make(chan struct{})}
	h.packetProcessor = processor
	consumerDone := make(chan struct{})
	go func() { defer close(consumerDone); h.analyzeEvents() }()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(processor.release) }) }
	t.Cleanup(func() { release(); h.cancel(); <-consumerDone })
	buffer := h.captureManager.GetPacketBuffer()
	for i := range 2 {
		info := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", uint32(100+i))
		require.True(t, buffer.Send(info))
	}
	select {
	case <-processor.entered:
	case <-time.After(time.Second):
		t.Fatal("first accepted packet did not reach consumer")
	}
	ctx, cancel := context.WithTimeout(h.ctx, time.Second)
	defer cancel()
	drained := make(chan error, 1)
	go func() { drained <- buffer.Drain(ctx) }()
	select {
	case err := <-drained:
		t.Fatalf("drain passed unfinished synchronous packet processing: %v", err)
	default:
	}
	release()
	require.NoError(t, <-drained)
	require.EqualValues(t, 2, processor.calls.Load())
	require.Zero(t, h.statsCollector.GetDropped(), "drain markers are not rejected packet products")
}

func TestEventBufferDrainMarkerDoesNotAcquireAnalysisLock(t *testing.T) {
	h, probe := eventCaptureAdmissionHunter(t)
	h.eventMu.Lock()
	defer h.eventMu.Unlock()
	consumerDone := make(chan struct{})
	go func() { defer close(consumerDone); h.analyzeEvents() }()
	t.Cleanup(func() { h.cancel(); <-consumerDone })
	ctx, cancel := context.WithTimeout(h.ctx, time.Second)
	defer cancel()
	require.NoError(t, h.captureManager.GetPacketBuffer().Drain(ctx))
	require.Zero(t, probe.calls.Load())
	require.Zero(t, h.statsCollector.GetDropped())
}

func TestEventBufferDrainCancellationLeavesConsumerProcessingIntact(t *testing.T) {
	h, _ := eventCaptureAdmissionHunter(t)
	processor := &drainBoundaryProcessor{entered: make(chan struct{}, 1), release: make(chan struct{})}
	h.packetProcessor = processor
	consumerDone := make(chan struct{})
	go func() { defer close(consumerDone); h.analyzeEvents() }()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(processor.release) }) }
	t.Cleanup(func() { release(); h.cancel(); <-consumerDone })
	buffer := h.captureManager.GetPacketBuffer()
	info := eventEpochInfo(t, h, h.captureManager.ActiveCaptureEpoch(), h.config.HunterID, "GET / HTTP/1.1\r\n\r\n", 100)
	require.True(t, buffer.Send(info))
	select {
	case <-processor.entered:
	case <-time.After(time.Second):
		t.Fatal("accepted packet did not reach consumer")
	}
	ctx, cancel := context.WithCancel(h.ctx)
	drained := make(chan error, 1)
	go func() { drained <- buffer.Drain(ctx) }()
	cancel()
	select {
	case err := <-drained:
		require.True(t, errors.Is(err, context.Canceled))
	case <-time.After(time.Second):
		t.Fatal("canceled drain still waits on the blocked consumer")
	}
	release()
	ctx, cancel = context.WithTimeout(h.ctx, time.Second)
	defer cancel()
	require.NoError(t, buffer.Drain(ctx))
	require.EqualValues(t, 1, processor.calls.Load(), "control markers must never become packet work")
	require.Zero(t, h.statsCollector.GetDropped())
}
