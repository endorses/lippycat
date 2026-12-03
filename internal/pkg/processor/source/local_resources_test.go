package source

import (
	"context"
	"math"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestNormalizeLocalResourcesDefaultsAndDurationBounds(t *testing.T) {
	cfg, err := NormalizeLocalSourceConfig(LocalSourceConfig{})
	require.NoError(t, err)
	require.Equal(t, 100, cfg.BatchSize)
	require.Equal(t, 1000, cfg.BatchBuffer)
	require.Equal(t, 10000, cfg.BufferSize)
	require.Zero(t, cfg.SIPBufferSize)
	require.Equal(t, defaultCallFilterCacheSize, cfg.CallFilterCacheSize)
	require.Equal(t, 100*time.Millisecond, cfg.BatchTimeout)
	cfg, err = NormalizeLocalSourceConfig(LocalSourceConfig{BatchTimeout: time.Duration(math.MaxInt64)})
	require.NoError(t, err, "positive typed durations need no arbitrary maximum")
	require.Equal(t, time.Duration(math.MaxInt64), cfg.BatchTimeout)
}

func TestLocalResourcesRejectNegativeAndOverflowBeforeConstruction(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	for _, tc := range []struct {
		name string
		cfg  LocalSourceConfig
		want string
	}{
		{"batch", LocalSourceConfig{BatchSize: -1}, "batch_size"},
		{"regular", LocalSourceConfig{BufferSize: -1}, "buffer_size"},
		{"sip", LocalSourceConfig{SIPBufferSize: -1}, "sip_buffer_size"},
		{"batch_queue", LocalSourceConfig{BatchBuffer: -1}, "batch_buffer"},
		{"cache", LocalSourceConfig{CallFilterCacheSize: -1}, "call_filter_cache_size"},
		{"timeout", LocalSourceConfig{BatchTimeout: -time.Nanosecond}, "batch_timeout"},
		{"batch_bytes", LocalSourceConfig{BatchSize: maxInt}, "batch_size allocation"},
		{"queue_bytes", LocalSourceConfig{BatchBuffer: maxInt}, "batch_buffer allocation"},
		{"regular_bytes", LocalSourceConfig{BufferSize: maxInt}, "buffer_size allocation"},
		{"sip_bytes", LocalSourceConfig{SIPBufferSize: maxInt}, "sip_buffer_size allocation"},
		{"cache_bytes", LocalSourceConfig{CallFilterCacheSize: maxInt}, "call_filter_cache_size allocation"},
		{"batch_aggregate", LocalSourceConfig{BatchSize: maxInt / 16, BatchBuffer: 16}, "batch aggregate"},
		{"lane_aggregate", LocalSourceConfig{BufferSize: maxInt / (2 * int(unsafe.Sizeof(capture.PacketInfo{})))}, "capture lane aggregate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface {
				t.Fatal("capture provider invoked for invalid configuration")
				return nil
			}
			_, err := NormalizeLocalSourceConfig(cfg)
			require.ErrorContains(t, err, tc.want)
			checked, checkedErr := NewLocalSourceChecked(cfg)
			require.Nil(t, checked)
			require.EqualError(t, checkedErr, err.Error())
			legacy := NewLocalSource(cfg)
			require.NotNil(t, legacy)
			require.EqualError(t, legacy.Start(context.Background()), err.Error())
			require.EqualError(t, legacy.Start(nil), err.Error(), "invalid source must reject before creating a context")
			require.Nil(t, legacy.packetBuffer.Load())
			require.Nil(t, legacy.radiusProcessor)
			require.False(t, legacy.IsStarted())
			_, open := <-legacy.Batches()
			require.False(t, open)
			legacy.Stop()
		})
	}
}

func TestLocalQueuesRejectRuntimeAllocationRange(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("capacities exercise the amd64 runtime allocation range")
	}
	// Each impossible allocation exceeds 2^57 bytes, but the aggregate
	// checked size still fits in a native int.
	batchSlots := uint64(1) << 55
	packetSlots := (uint64(1)<<58)/uint64(unsafe.Sizeof(capture.PacketInfo{})) + 1
	for _, tc := range []struct {
		field string
		cfg   LocalSourceConfig
	}{
		{"batch_size", LocalSourceConfig{BatchSize: int(batchSlots), BatchBuffer: 1}},
		{"batch_buffer", LocalSourceConfig{BatchSize: 1, BatchBuffer: int(batchSlots)}},
		{"buffer_size", LocalSourceConfig{BufferSize: int(packetSlots), SIPBufferSize: 1}},
		{"sip_buffer_size", LocalSourceConfig{BufferSize: 1, SIPBufferSize: int(packetSlots)}},
	} {
		t.Run(tc.field, func(t *testing.T) {
			_, err := NormalizeLocalSourceConfig(tc.cfg)
			require.NoError(t, err)
			owner, err := NewLocalSourceChecked(tc.cfg)
			require.Nil(t, owner)
			require.ErrorContains(t, err, tc.field+": cannot")
		})
	}
}

func TestCheckedLocalSourcePreservesValidTypedConfiguration(t *testing.T) {
	cfg := LocalSourceConfig{BatchSize: 2, BatchBuffer: 3, BufferSize: 4, SIPBufferSize: 5, CallFilterCacheSize: 6, BatchTimeout: time.Nanosecond}
	s, err := NewLocalSourceChecked(cfg)
	require.NoError(t, err)
	t.Cleanup(s.radiusProcessor.Close)
	require.Equal(t, cfg.BatchSize, cap(s.currentBatch))
	require.Equal(t, cfg.BatchBuffer, cap(s.batches))
	require.Equal(t, cfg.BatchTimeout, s.config.BatchTimeout)
	require.Equal(t, cfg.SIPBufferSize, s.config.SIPBufferSize)
	require.Equal(t, cfg.CallFilterCacheSize, s.callFilterCache.maxSize)
	require.NotNil(t, s.initialLanes)
	require.Nil(t, s.packetBuffer.Load())
	s.Stop()
	require.Nil(t, s.initialLanes, "stop releases unused channel storage")
}
