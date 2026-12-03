package source

import (
	"fmt"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// NormalizeLocalSourceConfig applies typed zero defaults and validates native
// allocation arithmetic before constructors allocate channels or capture state.
// It supplies no process-memory acceptance target.
func NormalizeLocalSourceConfig(cfg LocalSourceConfig) (LocalSourceConfig, error) {
	if cfg.KernelBufferBytes != nil {
		size, err := pcaptypes.ResolveKernelBufferBytes(*cfg.KernelBufferBytes)
		if err != nil {
			return LocalSourceConfig{}, err
		}
		cfg.KernelBufferBytes = &size
	}
	if len(cfg.OfflineFiles) > 0 && cfg.OfflineReaderLimits == nil {
		limits := capture.DefaultOfflineReaderLimits()
		cfg.OfflineReaderLimits = &limits
	}
	if cfg.OfflineReaderLimits != nil {
		if len(cfg.OfflineFiles) == 0 {
			return LocalSourceConfig{}, fmt.Errorf("offline reader limits require offline files")
		}
		limits, err := cfg.OfflineReaderLimits.Resolve()
		if err != nil {
			return LocalSourceConfig{}, fmt.Errorf("offline reader limits: %w", err)
		}
		cfg.OfflineReaderLimits = &limits
		if uint64(len(cfg.OfflineFiles)) > uint64(limits.MaxFiles) {
			return LocalSourceConfig{}, fmt.Errorf("offline capture supports at most %d sources", limits.MaxFiles)
		}
	}
	if cfg.OfflinePasses != nil {
		if *cfg.OfflinePasses == 0 {
			return LocalSourceConfig{}, fmt.Errorf("offline passes must be positive")
		}
		if len(cfg.OfflineFiles) == 0 {
			return LocalSourceConfig{}, fmt.Errorf("offline passes require offline files")
		}
	}
	if cfg.OfflinePace && len(cfg.OfflineFiles) == 0 {
		return LocalSourceConfig{}, fmt.Errorf("timestamp pacing requires offline files")
	}
	for _, field := range []struct {
		name  string
		value int
	}{
		{"batch_size", cfg.BatchSize}, {"buffer_size", cfg.BufferSize},
		{"sip_buffer_size", cfg.SIPBufferSize}, {"batch_buffer", cfg.BatchBuffer},
		{"call_filter_cache_size", cfg.CallFilterCacheSize},
	} {
		if field.value < 0 {
			return LocalSourceConfig{}, fmt.Errorf("%s must be non-negative (got %d)", field.name, field.value)
		}
	}
	if cfg.BatchTimeout < 0 {
		return LocalSourceConfig{}, fmt.Errorf("batch_timeout must be non-negative (got %s)", cfg.BatchTimeout)
	}
	if cfg.BatchSize == 0 {
		cfg.BatchSize = 100
	}
	if cfg.BatchTimeout == 0 {
		cfg.BatchTimeout = 100 * time.Millisecond
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 10000
	}
	if cfg.BatchBuffer == 0 {
		cfg.BatchBuffer = 1000
	}
	if cfg.CallFilterCacheSize == 0 {
		cfg.CallFilterCacheSize = defaultCallFilterCacheSize
	}
	if cfg.ForwardingPayloadBytes == 0 {
		cfg.ForwardingPayloadBytes = payloadbudget.DefaultBytes
	}
	if cfg.CapturePayloadBytes == 0 {
		cfg.CapturePayloadBytes = capture.DefaultInputPayloadBytes
	}
	maxInt := uint64(^uint(0) >> 1)
	checkProduct := func(name string, count, size uint64) error {
		if size != 0 && count > maxInt/size {
			return fmt.Errorf("%s allocation exceeds native integer representation", name)
		}
		return nil
	}
	for _, field := range []struct {
		name  string
		count int
		size  uintptr
	}{
		{"batch_size", cfg.BatchSize, unsafe.Sizeof((*pipeline.PacketEnvelope)(nil))},
		{"batch_buffer", cfg.BatchBuffer, unsafe.Sizeof((*PacketBatch)(nil))},
		{"buffer_size", cfg.BufferSize, unsafe.Sizeof(capture.PacketInfo{})},
		{"sip_buffer_size", cfg.SIPBufferSize, unsafe.Sizeof(capture.PacketInfo{})},
		{"call_filter_cache_size", cfg.CallFilterCacheSize, unsafe.Sizeof(cachedFilterOrder{})},
	} {
		if err := checkProduct(field.name, uint64(field.count), uint64(field.size)); err != nil {
			return LocalSourceConfig{}, err
		}
	}
	sip := cfg.SIPBufferSize
	if sip == 0 {
		sip = cfg.BufferSize
	}
	// The output lane matches the regular capacity. TotalCapacity returns int.
	regular := uint64(cfg.BufferSize)
	if regular > (maxInt-uint64(sip))/2 {
		return LocalSourceConfig{}, fmt.Errorf("capture lane aggregate capacity exceeds native integer representation")
	}
	lanes := 2*regular + uint64(sip)
	if err := checkProduct("capture lane aggregate", lanes, uint64(unsafe.Sizeof(capture.PacketInfo{}))); err != nil {
		return LocalSourceConfig{}, err
	}
	// Queued batches plus the current batch each retain a pointer slice.
	if uint64(cfg.BatchBuffer) == maxInt {
		return LocalSourceConfig{}, fmt.Errorf("batch aggregate capacity exceeds native integer representation")
	}
	if err := checkProduct("batch aggregate", uint64(cfg.BatchBuffer)+1, uint64(cfg.BatchSize)); err != nil {
		return LocalSourceConfig{}, err
	}
	if err := checkProduct("batch aggregate", (uint64(cfg.BatchBuffer)+1)*uint64(cfg.BatchSize), uint64(unsafe.Sizeof((*pipeline.PacketEnvelope)(nil)))); err != nil {
		return LocalSourceConfig{}, err
	}
	return cfg, nil
}

// A byte count can fit in an int and still exceed the runtime's single
// allocation range. Only the two configurable batch allocations are guarded.
func prepareLocalBatchStorage(batchSize, batchBuffer int) (batch []*pipeline.PacketEnvelope, queue chan *PacketBatch, err error) {
	field, count := "batch_size", batchSize
	defer func() {
		if cause := recover(); cause != nil {
			batch, queue = nil, nil
			err = fmt.Errorf("%s: cannot allocate capacity %d: %v", field, count, cause)
		}
	}()
	batch = make([]*pipeline.PacketEnvelope, 0, batchSize)
	field, count = "batch_buffer", batchBuffer
	queue = make(chan *PacketBatch, batchBuffer)
	return batch, queue, nil
}
