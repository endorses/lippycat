//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/stretchr/testify/require"
)

type productionAdmissionProcessor struct{ calls atomic.Int32 }

func (p *productionAdmissionProcessor) ProcessPacket(capture.PacketInfo) bool {
	p.calls.Add(1)
	return true
}

func TestClosedProductionDoesNotAdvanceObservationOrEnterNativeProcessor(t *testing.T) {
	buffer := capture.NewPacketBuffer(t.Context(), 2)
	t.Cleanup(buffer.Close)
	clock := observationclock.NewReplay()
	refused := make(chan struct{}, 1)
	manager := New(Config{BatchSize: 1, ProductionDecision: func() ProductionDecision { refused <- struct{}{}; return ProductionRefused }}, &flowStats{}, testPacketBufferProvider{buffer: buffer}, context.Background(), nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	manager.SetApplicationFilter(&observationFilter{clock})
	processor := &productionAdmissionProcessor{}
	manager.SetPacketProcessor(processor)
	var wg sync.WaitGroup
	wg.Add(1)
	go manager.ForwardPackets(&wg)
	info := sipPacketInfo(t)
	info.ObservationTime, info.ObservationTimeKnown = time.Unix(100, 0), true
	require.True(t, buffer.Send(info))
	select {
	case <-refused:
	case <-time.After(time.Second):
		t.Fatal("production gate did not observe input")
	}
	buffer.CloseInputs()
	wg.Wait()
	require.True(t, clock.Now().IsZero(), "refused records cannot age native observation state")
	require.Zero(t, processor.calls.Load())
}
