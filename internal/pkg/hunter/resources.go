//go:build hunter || all

package hunter

import (
	"fmt"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// NormalizeResourceConfig resolves omitted library defaults and rejects unsafe
// arithmetic before a queue, capture source or persistent store is created. CLI
// resolution separately rejects an explicit zero for positive-only settings.
func NormalizeResourceConfig(config Config) (Config, error) {
	var err error
	if config.ForwardingPayloadBytes == 0 {
		config.ForwardingPayloadBytes = payloadbudget.DefaultBytes
	}
	if config.CapturePayloadBytes == 0 {
		config.CapturePayloadBytes = capture.DefaultInputPayloadBytes
	}
	if config.KernelBufferBytes != nil {
		if _, err := pcaptypes.ResolveKernelBufferBytes(*config.KernelBufferBytes); err != nil {
			return Config{}, err
		}
	}
	if config.ReadTimeoutMS != nil {
		if _, err := pcaptypes.ResolveReadTimeout(*config.ReadTimeoutMS); err != nil {
			return Config{}, err
		}
	}
	config.SIPPriority, err = config.SIPPriority.Resolve()
	if err != nil {
		return Config{}, fmt.Errorf("hunter.sip_priority: %w", err)
	}
	if config.Snaplen != 0 {
		if err := pcaptypes.ValidateSnaplen(config.Snaplen); err != nil {
			return Config{}, fmt.Errorf("hunter.capture.snaplen: %w", err)
		}
	}
	for _, field := range []struct {
		name  string
		value *int
		def   int
	}{
		{"buffer_size", &config.BufferSize, 10000},
		{"sip_buffer_size", &config.SIPBufferSize, 0},
		{"batch_size", &config.BatchSize, 64},
		{"batch_queue_size", &config.BatchQueueSize, 1000},
	} {
		if *field.value < 0 {
			return Config{}, fmt.Errorf("hunter.%s must be non-negative", field.name)
		}
		if *field.value == 0 {
			*field.value = field.def
		}
	}
	for _, field := range []struct {
		name  string
		value *time.Duration
		def   time.Duration
	}{
		{"batch_timeout_ms", &config.BatchTimeout, 100 * time.Millisecond},
		{"slow_interval_ms", &config.SlowInterval, 100 * time.Millisecond},
		{"send_timeout", &config.SendTimeout, 5 * time.Second},
	} {
		if *field.value < 0 {
			return Config{}, fmt.Errorf("hunter.%s must be positive", field.name)
		}
		if *field.value == 0 {
			*field.value = field.def
		}
	}
	if config.MaxBufferedBatches < 0 {
		return Config{}, fmt.Errorf("hunter.max_buffered_batches must be non-negative")
	}
	maximum := int(^uint(0) >> 1)
	effectiveSIP := config.SIPBufferSize
	if effectiveSIP == 0 {
		effectiveSIP = config.BufferSize
	}
	if config.BufferSize > maximum/2 || effectiveSIP > maximum-2*config.BufferSize {
		return Config{}, fmt.Errorf("hunter packet buffer aggregate capacity overflows int")
	}
	for _, field := range []struct {
		name  string
		count int
		size  uintptr
	}{
		{"buffer_size", config.BufferSize, unsafe.Sizeof(capture.PacketInfo{})},
		{"sip_buffer_size", effectiveSIP, unsafe.Sizeof(capture.PacketInfo{})},
		{"batch_size", config.BatchSize, unsafe.Sizeof((*pipeline.PacketEnvelope)(nil))},
		{"batch_queue_size", config.BatchQueueSize, unsafe.Sizeof((*pipeline.PacketBatch)(nil))},
	} {
		if field.count > maximum/int(field.size) {
			return Config{}, fmt.Errorf("hunter.%s allocation size overflows int", field.name)
		}
	}
	if config.BatchQueueSize > maximum/config.BatchSize {
		return Config{}, fmt.Errorf("hunter queued packet capacity overflows int")
	}
	shutdown, err := (huntershutdown.Limits{DrainTimeout: config.ShutdownDrainTimeout, Timeout: config.ShutdownTimeout}).Normalize()
	if err != nil {
		return Config{}, err
	}
	config.ShutdownDrainTimeout, config.ShutdownTimeout = shutdown.DrainTimeout, shutdown.Timeout
	return config, nil
}

// The Go runtime can reject a channel whose byte count fits in an int.
// Recover only around the actual allocation, before the hunter opens resources.
func newHunterBatchQueue(capacity int) (queue chan *pipeline.PacketBatch, err error) {
	defer func() {
		if cause := recover(); cause != nil {
			err = fmt.Errorf("hunter.batch_queue_size: cannot create channel with %d batches: %v", capacity, cause)
		}
	}()
	return make(chan *pipeline.PacketBatch, capacity), nil
}
