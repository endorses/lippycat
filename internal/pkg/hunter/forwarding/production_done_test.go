//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestProductionDoneWaitsForProtocolFinishAndFinalCustody(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 1)
	defer buffer.Close()
	enteredFinish, releaseFinish := make(chan struct{}), make(chan struct{})
	enteredSink, releaseSink := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(releaseFinish) })
	sink := sync.OnceFunc(func() { close(releaseSink) })
	defer finish()
	defer sink()
	var m *Manager
	m = New(Config{BatchSize: 10, BatchTimeout: time.Hour, FinishCapture: func(ended bool) {
		close(enteredFinish)
		<-releaseFinish
		_, err := m.AddObservedPacket(&pipeline.PacketEnvelope{})
		require.NoError(t, err)
	}, BatchSink: func(batch *pipeline.PacketBatch) error { close(enteredSink); <-releaseSink; return nil }}, &flowStats{}, testPacketBufferProvider{buffer: buffer}, ctx, nil)
	defer func() { require.NoError(t, m.Close()) }()
	var wg sync.WaitGroup
	wg.Add(1)
	go m.ForwardPackets(&wg)
	buffer.CloseInputs()
	select {
	case <-enteredFinish:
	case <-time.After(time.Second):
		t.Fatal("protocol finisher not reached")
	}
	select {
	case <-m.ProductionDone():
		t.Fatal("production ended before finalizer")
	default:
	}
	finish()
	select {
	case <-enteredSink:
	case <-time.After(time.Second):
		t.Fatal("final custody not reached")
	}
	select {
	case <-m.ProductionDone():
		t.Fatal("production ended before final custody")
	default:
	}
	sink()
	select {
	case <-m.ProductionDone():
	case <-time.After(time.Second):
		t.Fatal("production completion not published")
	}
	require.NoError(t, ctx.Err(), "finite producer completion keeps transport context alive")
	wg.Wait()
}
