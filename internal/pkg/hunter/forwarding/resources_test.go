//go:build hunter || all

package forwarding

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestForwardingResourceDefaultsAndExplicitValues(t *testing.T) {
	got, err := NormalizeResourceConfig(Config{})
	require.NoError(t, err)
	require.Equal(t, 64, got.BatchSize)
	require.Equal(t, 100*time.Millisecond, got.BatchTimeout)
	require.Equal(t, 100*time.Millisecond, got.SlowSendInterval)
	require.Equal(t, constants.DefaultSendTimeout, got.SendTimeout)
	require.Zero(t, got.BufferSize)
	require.Zero(t, got.BatchQueueSize)
	explicit := Config{BatchSize: 7, BufferSize: 19, BatchQueueSize: 23, BatchTimeout: time.Second, SlowSendInterval: 2 * time.Second, SendTimeout: 3 * time.Second}
	got, err = NormalizeResourceConfig(explicit)
	require.NoError(t, err)
	require.Equal(t, explicit, got)
}
func TestPreparedStagingTransfersOnceAcrossForwardingManagers(t *testing.T) {
	staging, err := PrepareBatchStaging(3)
	require.NoError(t, err)
	config := Config{BatchSize: 2, PreparedBatchStaging: staging, BatchSink: func(*pipeline.PacketBatch) error { return nil }}
	_, err = NewChecked(config, &flowStats{}, nil, t.Context(), nil)
	require.ErrorContains(t, err, "forwarding.batch_size")

	config.BatchSize = 3
	var initial []*pipeline.PacketEnvelope
	claim := staging.claim
	config.PreparedBatchStaging.claim = func() []*pipeline.PacketEnvelope {
		batch := claim()
		if batch != nil {
			initial = batch
		}
		return batch
	}
	first, err := NewChecked(config, &flowStats{}, nil, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })
	require.Equal(t, 3, cap(first.currentBatch))
	require.NotNil(t, initial)
	require.True(t, unsafe.SliceData(first.currentBatch) == unsafe.SliceData(initial))
	second, err := NewChecked(config, &flowStats{}, nil, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })
	require.Equal(t, 3, cap(second.currentBatch))
	require.True(t, unsafe.SliceData(second.currentBatch) != unsafe.SliceData(initial))
}

func TestDirectForwardingRefusesRuntimeBatchCapacityBeforeDisk(t *testing.T) {
	if runtime.GOARCH != "amd64" || runtime.Compiler != "gc" {
		t.Skip("requires a statically countable batch larger than the amd64 virtual address space")
	}
	capacity := uint64(1) << 55
	path := filepath.Join(t.TempDir(), "overflow")
	manager, err := NewChecked(Config{BatchSize: int(capacity), DiskBufferEnabled: true, DiskBufferDir: path}, &flowStats{}, nil, t.Context(), nil)
	require.Nil(t, manager)
	require.ErrorContains(t, err, "forwarding.batch_size")
	require.NoDirExists(t, path)
}

func TestForwardingResourceValidationBeforeConstructorEffects(t *testing.T) {
	maximum := int(^uint(0) >> 1)
	cases := []struct {
		name   string
		config Config
	}{
		{"negative batch", Config{BatchSize: -1}},
		{"negative input", Config{BufferSize: -1}},
		{"negative queue", Config{BatchQueueSize: -1}},
		{"negative timeout", Config{BatchTimeout: -1}},
		{"negative slow", Config{SlowSendInterval: -1}},
		{"negative send", Config{SendTimeout: -1}},
		{"batch bytes", Config{BatchSize: maximum/int(unsafe.Sizeof((*pipeline.PacketEnvelope)(nil))) + 1}},
		{"queue bytes", Config{BatchQueueSize: maximum/int(unsafe.Sizeof((*pipeline.PacketBatch)(nil))) + 1}},
		{"input bytes", Config{BufferSize: maximum/int(unsafe.Sizeof(capture.PacketInfo{})) + 1}},
		{"queued products", Config{BatchSize: maximum / int(unsafe.Sizeof((*pipeline.PacketEnvelope)(nil))), BatchQueueSize: 16}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			config := tt.config
			dir := filepath.Join(t.TempDir(), "must-not-exist")
			config.DiskBufferEnabled = true
			config.DiskBufferDir = dir
			generation := captureGenerations.Load()
			m, err := NewChecked(config, nil, nil, nil, nil)
			require.Error(t, err)
			require.Nil(t, m)
			_, statErr := os.Stat(dir)
			require.True(t, os.IsNotExist(statErr))
			require.Equal(t, generation, captureGenerations.Load())
		})
	}
}
func TestForwardingLegacyInvalidManagerIsInertWithNilDependencies(t *testing.T) {
	m := New(Config{BatchTimeout: -1}, nil, nil, nil, nil)
	err := m.InitError()
	require.Error(t, err)
	require.Nil(t, m.radiusProcessor)
	require.Nil(t, m.diskBuffer)
	require.Nil(t, m.pacer)
	require.Empty(t, m.currentBatch)
	select {
	case <-m.ProductionDone():
	default:
		t.Fatal("failed constructor did not finish production")
	}
	require.ErrorIs(t, m.Close(), err)
	require.ErrorIs(t, m.Close(), err)
	require.ErrorIs(t, m.ApplyCapturePolicy(nil, func() error { t.Fatal("policy invoked"); return nil }), err)
	require.ErrorIs(t, m.ApplySelectionPolicy(func() error { t.Fatal("selection invoked"); return nil }), err)
	require.ErrorIs(t, m.WithCaptureBoundary(func() error { t.Fatal("boundary invoked"); return nil }), err)
	require.False(t, m.WithObservedCaptureBoundary(0, func() bool { t.Fatal("observed callback invoked"); return true }))
	ok, observedErr := m.AddObservedPacket(nil)
	require.False(t, ok)
	require.ErrorIs(t, observedErr, err)
	require.False(t, m.AddPacketToBatch(nil))
	m.SetStream(nil)
	m.ReleaseAdmission()
	m.SetDisconnectCallback(func() { t.Error("disconnect callback invoked") })
	m.SetPacketProcessor(nil)
	m.SetApplicationFilter(nil)
	m.SetDNSMetadataProvider(nil)
	m.HandleFlowControl(nil)
	m.SendBatch()
	m.Wait()
	var wg sync.WaitGroup
	wg.Add(1)
	m.ForwardPackets(&wg)
	wg.Wait()
	m.ForwardPackets(nil)
	require.Nil(t, m.GetDiskBufferMetrics())
	require.Equal(t, err, m.InitError())
}
func TestForwardingCheckedDefaultsProduceNormalBatch(t *testing.T) {
	var delivered []*pipeline.PacketBatch
	m, err := NewChecked(Config{BatchSink: func(batch *pipeline.PacketBatch) error { delivered = append(delivered, batch); return nil }}, &flowStats{}, nil, context.Background(), nil)
	require.NoError(t, err)
	require.NoError(t, m.InitError())
	require.Equal(t, 64, cap(m.currentBatch))
	require.Equal(t, 100*time.Millisecond, m.config.BatchTimeout)
	require.False(t, m.AddPacketToBatch(packet()))
	m.SendBatch()
	require.Len(t, delivered, 1)
	require.Len(t, delivered[0].Packets, 1)
	require.NoError(t, m.Close())
}
