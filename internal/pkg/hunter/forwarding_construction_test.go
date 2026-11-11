//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

type forwardingConstructionCase struct {
	name, field string
	mutate      func(*Config)
}

func forwardingConstructionCases() []forwardingConstructionCase {
	return []forwardingConstructionCase{
		{"negative batch", "batch_size", func(c *Config) { c.BatchSize = -1 }},
		{"overflowing batch", "batch_size", func(c *Config) { c.BatchSize = int(^uint(0) >> 1) }},
		{"negative timeout", "batch_timeout", func(c *Config) { c.BatchTimeout = -time.Nanosecond }},
		{"negative send timeout", "send_timeout", func(c *Config) { c.SendTimeout = -time.Nanosecond }},
		{"negative slow interval", "slow_send_interval", func(c *Config) { c.SlowInterval = -time.Nanosecond }},
	}
}

func constructionHunter(t *testing.T) (*Hunter, *atomic.Int32) {
	t.Helper()
	var captureEnumerations atomic.Int32
	h, err := New(Config{
		HunterID: "checked-forwarding", ProcessorAddr: "127.0.0.1:1",
		BufferSize: 8, BatchSize: 2, BatchTimeout: time.Hour, NoFilterPolicy: "allow",
		CaptureInterfaces: func() []pcaptypes.PcapInterface {
			captureEnumerations.Add(1)
			return nil
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	return h, &captureEnumerations
}

func assertNoConstructionCapture(t *testing.T, h *Hunter, enumerations *atomic.Int32) {
	t.Helper()
	require.Nil(t, h.packetProducer)
	require.False(t, h.captureManager.CaptureActive())
	require.Empty(t, h.captureManager.ActiveCaptureEpoch())
	require.Zero(t, enumerations.Load(), "invalid construction must not enumerate or open a capture device")
}

func TestHunterCheckedForwardingRejectsMutatedResourcesBeforeConstruction(t *testing.T) {
	for _, tc := range forwardingConstructionCases() {
		t.Run(tc.name, func(t *testing.T) {
			h, enumerations := constructionHunter(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.ctx, h.cancel = ctx, cancel
			// Enable disk custody only after Hunter.New. Invalid forwarding
			// resources must be rejected before its constructor can create it.
			diskPath := filepath.Join(t.TempDir(), "must-not-create")
			h.config.DiskBufferEnabled, h.config.DiskBufferDir = true, diskPath
			tc.mutate(&h.config)
			queued := &pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: "prior-generation"}}
			h.batchQueue <- queued
			manager, err := h.CreateForwardingManagerChecked(ctx, nil)
			require.ErrorContains(t, err, tc.field)
			require.Nil(t, manager)
			require.Same(t, err, h.terminalError(), "route construction must latch its original returned cause")
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			require.Len(t, h.batchQueue, 1, "rejected route cannot consume retained batches")
			require.Same(t, queued, <-h.batchQueue)
			_, statErr := os.Stat(diskPath)
			require.ErrorIs(t, statErr, os.ErrNotExist)
			assertNoConstructionCapture(t, h, enumerations)
			h.failTerminal(errors.New("later construction cleanup"))
			require.Same(t, err, h.terminalError())
		})
	}
}

func TestHunterReliableProducerReturnsConstructionFailureSynchronously(t *testing.T) {
	for _, tc := range forwardingConstructionCases() {
		t.Run(tc.name, func(t *testing.T) {
			h, enumerations := constructionHunter(t)
			h.packetSpool = finiteCompletionSpool(t, packetspool.DropNew)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.ctx, h.cancel = ctx, cancel
			tc.mutate(&h.config)
			err := h.startReliablePacketProducer()
			require.ErrorContains(t, err, "construct reliable packet producer")
			require.ErrorContains(t, err, tc.field)
			require.NoError(t, ctx.Err(), "synchronous setup failure belongs to the caller's startup boundary")
			require.NoError(t, h.terminalError())
			assertNoConstructionCapture(t, h, enumerations)
			require.Zero(t, h.packetSpool.Status().LastSequence)
			joined := make(chan struct{})
			go func() { h.wg.Wait(); close(joined) }()
			select {
			case <-joined:
			case <-time.After(5 * time.Second):
				t.Fatal("rejected producer started a capture worker")
			}
		})
	}
}

func TestHunterStartRejectsInvalidProducerBeforeCapture(t *testing.T) {
	for _, tc := range forwardingConstructionCases() {
		t.Run(tc.name, func(t *testing.T) {
			h, enumerations := constructionHunter(t)
			h.packetSpool = finiteCompletionSpool(t, packetspool.DropNew)
			tc.mutate(&h.config)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := h.Start(ctx)
			require.ErrorContains(t, err, "start reliable raw producer")
			require.ErrorContains(t, err, tc.field)
			require.Same(t, err, h.terminalError(), "startup must preserve construction failure through cleanup")
			require.NoError(t, ctx.Err(), "test deadline cannot be the reason startup returned")
			assertNoConstructionCapture(t, h, enumerations)
		})
	}
}

func TestHunterCheckedReliableSenderRefusesMissingAdapterWithoutFallback(t *testing.T) {
	h, enumerations := constructionHunter(t)
	h.packetSpool = finiteCompletionSpool(t, packetspool.DropNew)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.ctx, h.cancel = ctx, cancel
	config, err := h.reliableSenderConfig(nil)
	require.ErrorContains(t, err, "reliable raw stream adapter missing")
	require.False(t, config.ExternalProducer)
	require.Nil(t, config.DurableSendNext)
	require.Nil(t, config.BatchSink)
	manager, err := h.CreateForwardingManagerChecked(ctx, nil)
	require.ErrorContains(t, err, "construct reliable raw sender")
	require.Nil(t, manager, "a missing durable adapter cannot fall back to mixed/default forwarding")
	require.Same(t, err, h.terminalError())
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	assertNoConstructionCapture(t, h, enumerations)
	require.Zero(t, h.packetSpool.Status().LastSequence)
}

func TestHunterLegacyForwardingFactoryReturnsNilOnInvalidConstruction(t *testing.T) {
	h, enumerations := constructionHunter(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.ctx, h.cancel = ctx, cancel
	h.config.BatchTimeout = -time.Nanosecond
	require.Nil(t, h.CreateForwardingManager(ctx, nil), "legacy factory cannot attach an inert failed manager")
	require.ErrorContains(t, h.terminalError(), "batch_timeout")
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	assertNoConstructionCapture(t, h, enumerations)
}

func TestHunterCheckedForwardingConstructsValidRouteWithoutStartingCapture(t *testing.T) {
	h, enumerations := constructionHunter(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.ctx, h.cancel = ctx, cancel
	const configuredTimeout = 37 * time.Second
	h.config.SendTimeout = configuredTimeout
	require.Equal(t, configuredTimeout, h.packetForwardingConfig().SendTimeout, "resolved transport timeout must reach forwarding construction")
	manager, err := h.CreateForwardingManagerChecked(ctx, nil)
	require.NoError(t, err)
	require.NotNil(t, manager)
	require.NoError(t, manager.InitError())
	require.NoError(t, h.terminalError())
	require.NoError(t, ctx.Err())
	assertNoConstructionCapture(t, h, enumerations)
	require.NoError(t, manager.Close())
}
