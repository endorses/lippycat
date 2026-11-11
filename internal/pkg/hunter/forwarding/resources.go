//go:build hunter || all

package forwarding

import (
	"fmt"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// NormalizeResourceConfig resolves omitted library defaults and validates count
// arithmetic before construction can allocate batches, open disk custody, create
// RADIUS state, or start senders. Queue and input-buffer storage are borrowed;
// their zero values remain unchanged and do not allocate replacement queues.
func NormalizeResourceConfig(config Config) (Config, error) {
	for _, field := range []struct {
		name  string
		value *int
		def   int
	}{
		{"batch_size", &config.BatchSize, 64}, {"buffer_size", &config.BufferSize, 0}, {"batch_queue_size", &config.BatchQueueSize, 0},
	} {
		if *field.value < 0 {
			return Config{}, fmt.Errorf("forwarding.%s must be non-negative", field.name)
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
		{"batch_timeout", &config.BatchTimeout, 100 * time.Millisecond}, {"slow_send_interval", &config.SlowSendInterval, 100 * time.Millisecond}, {"send_timeout", &config.SendTimeout, constants.DefaultSendTimeout},
	} {
		if *field.value < 0 {
			return Config{}, fmt.Errorf("forwarding.%s must be positive", field.name)
		}
		if *field.value == 0 {
			*field.value = field.def
		}
	}
	maximum := int(^uint(0) >> 1)
	for _, field := range []struct {
		name  string
		count int
		size  uintptr
	}{
		{"batch_size", config.BatchSize, unsafe.Sizeof((*pipeline.PacketEnvelope)(nil))},
		{"batch_queue_size", config.BatchQueueSize, unsafe.Sizeof((*pipeline.PacketBatch)(nil))},
		{"buffer_size", config.BufferSize, unsafe.Sizeof(capture.PacketInfo{})},
	} {
		if field.count > maximum/int(field.size) {
			return Config{}, fmt.Errorf("forwarding.%s allocation size overflows int", field.name)
		}
	}
	if config.BatchQueueSize > maximum/config.BatchSize {
		return Config{}, fmt.Errorf("forwarding queued packet capacity overflows int")
	}
	return config, nil
}

// InitError is immutable. Legacy New returns an inert manager on invalid input;
// new compositions should use NewChecked to handle rejection before attachment.
func (m *Manager) InitError() error { return m.initErr }
