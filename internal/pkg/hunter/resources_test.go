//go:build hunter || all

package hunter

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/stretchr/testify/require"
)

func TestLibraryResourceDefaultsAndExplicitOverrides(t *testing.T) {
	config, err := NormalizeResourceConfig(Config{})
	require.NoError(t, err)
	require.Equal(t, 10000, config.BufferSize)
	require.Zero(t, config.SIPBufferSize)
	require.Equal(t, 64, config.BatchSize)
	require.Equal(t, 1000, config.BatchQueueSize)
	require.Equal(t, 100*time.Millisecond, config.BatchTimeout)
	require.Equal(t, 100*time.Millisecond, config.SlowInterval)
	config, err = NormalizeResourceConfig(Config{BufferSize: 17, SIPBufferSize: 23, BatchSize: 37, BatchQueueSize: 53, BatchTimeout: time.Second, SlowInterval: 2 * time.Second})
	require.NoError(t, err)
	require.Equal(t, 17, config.BufferSize)
	require.Equal(t, 23, config.SIPBufferSize)
	require.Equal(t, 37, config.BatchSize)
	require.Equal(t, 53, config.BatchQueueSize)
	require.Equal(t, time.Second, config.BatchTimeout)
	require.Equal(t, 2*time.Second, config.SlowInterval)
}

func TestInvalidResourcesFailBeforeAllocationAndPersistentState(t *testing.T) {
	maximum := int(^uint(0) >> 1)
	for _, tc := range []struct {
		name   string
		config Config
		want   string
	}{
		{"negative buffer", Config{BufferSize: -1}, "buffer_size"},
		{"negative SIP", Config{SIPBufferSize: -1}, "sip_buffer_size"},
		{"negative batch", Config{BatchSize: -1}, "batch_size"},
		{"negative queue", Config{BatchQueueSize: -1}, "batch_queue_size"},
		{"negative timeout", Config{BatchTimeout: -time.Second}, "batch_timeout_ms"},
		{"negative slow", Config{SlowInterval: -time.Second}, "slow_interval_ms"},
		{"negative send timeout", Config{SendTimeout: -time.Second}, "send_timeout"},
		{"aggregate packet capacity", Config{BufferSize: maximum / 2, SIPBufferSize: maximum / 2}, "aggregate capacity"},
		{"packet allocation", Config{BufferSize: maximum / 4}, "allocation size"},
		{"SIP allocation", Config{SIPBufferSize: maximum / 2}, "allocation size"},
		{"batch allocation", Config{BatchSize: maximum}, "allocation size"},
		{"queue allocation", Config{BatchQueueSize: maximum}, "allocation size"},
		{"queue packet count", Config{BatchSize: maximum / 8, BatchQueueSize: 9}, "queued packet capacity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "persistent")
			config := tc.config
			config.HunterID, config.ProcessorAddr = "edge", "processor:55555"
			config.FilterPolicy = filterpolicy.Config{Mode: "shared", Domain: "shared", AuthorityID: "authority", TrustedCertFile: "authority.pem", StateFile: filepath.Join(root, "policy")}
			var h *Hunter
			var err error
			require.NotPanics(t, func() { h, err = New(config) })
			require.Nil(t, h)
			require.ErrorContains(t, err, tc.want)
			_, statErr := os.Stat(root)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func TestSIPPriorityLibraryConfigOwnsPortsAndRejectsInvalidLimits(t *testing.T) {
	ports := []uint16{5070}
	config, err := NormalizeResourceConfig(Config{SIPPriority: capture.SIPPriorityConfig{PromotionMaxFlows: 3, PromotionIdleTimeout: time.Second, PortHints: true, CleartextPorts: ports}})
	require.NoError(t, err)
	ports[0] = 5060
	require.Equal(t, []uint16{5070}, config.SIPPriority.CleartextPorts)
	for _, policy := range []capture.SIPPriorityConfig{{PromotionMaxFlows: -1}, {PromotionIdleTimeout: -time.Second}, {CleartextPorts: []uint16{0}}} {
		_, err := New(Config{ProcessorAddr: "processor:55555", SIPPriority: policy})
		require.ErrorContains(t, err, "sip_priority")
	}
}

func TestBatchQueueRuntimeRangeBeforeSourceAndSpool(t *testing.T) {
	if runtime.GOARCH != "amd64" || runtime.Compiler != "gc" {
		t.Skip("requires a statically countable queue larger than the amd64 virtual address space")
	}
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	// At eight bytes per slot this would need 2^58 bytes. The runtime
	// rejects it at the channel size check, without allocating the storage.
	slots := uint64(1) << 55
	for _, mode := range []string{"finite", "reliable"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "state")
			config := packetAccessPreflightConfig(t, root)
			if mode == "finite" {
				config.FilterPolicy = filterpolicy.Config{}
				config.Packets = packetforwarding.Config{}
				config.OfflineFiles = []string{filepath.Join(root, "missing.pcap")}
			}
			config.BatchQueueSize = int(slots)
			_, _, err := normalizeHunterConstruction(config)
			require.NoError(t, err)
			h, err := New(config)
			require.Nil(t, h)
			require.ErrorContains(t, err, "hunter.batch_queue_size")
			require.NoDirExists(t, root)
		})
	}
}

func TestHunterBatchQueueAllocation(t *testing.T) {
	// Multiplying MaxInt slots by pointer width overflows uintptr on both
	// 32- and 64-bit targets, so this call never attempts to allocate storage.
	queue, err := newHunterBatchQueue(math.MaxInt)
	require.Nil(t, queue)
	require.ErrorContains(t, err, "hunter.batch_queue_size")

	queue, err = newHunterBatchQueue(3)
	require.NoError(t, err)
	require.Equal(t, 3, cap(queue))
}
