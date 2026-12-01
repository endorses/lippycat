package voip

import (
	"context"
	"math"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// sipStreamFactory manages TCP stream creation and lifecycle
type sipStreamFactory struct {
	newReadTimer     func(time.Duration) *time.Timer
	streamsMu        sync.Mutex
	streamsHead      *bufferedSIPStream
	streamsCount     int
	ctx              context.Context
	cancel           context.CancelFunc
	activeGoroutines int64
	streamLimit      *tcpStreamLimit
	config           *Config
	configMutex      sync.RWMutex
	// autoTuneBatchSize is the configured/profile batch size restored when
	// auto-tuning pressure clears. backpressureEnabled makes transitions
	// idempotent so the monitor does not repeatedly halve or log the same state.
	autoTuneBatchSize   int
	backpressureEnabled bool
	lastLogTime         int64
	// lastStreamLimitLogTime rate-limits the MaxStreams rejection warning
	lastStreamLimitLogTime int64
	// lifecycleMu orders rearm worker registration before Shutdown begins Wait.
	lifecycleMu         sync.Mutex
	allWorkers          sync.WaitGroup // tracks all background goroutines
	streamWorkers       sync.WaitGroup // stream parsers, drained separately at replay EOF
	cleanupTicker       *time.Ticker
	closed              int32             // atomic flag to track if factory is closed
	handler             SIPMessageHandler // handler for processing complete SIP messages
	callActiveScoped    func(string, observationscope.Scope) bool
	callActiveSource    func(string, pipeline.SourceProvenance) bool
	callActive          func(string) bool // injected registry query for call-aware timeouts
	initializationError error
}

type SIPStreamFactory interface {
	reassembly.StreamFactory
	Shutdown() error
}

func NewSipStreamFactory(ctx context.Context, handler SIPMessageHandler) SIPStreamFactory {
	return NewSipStreamFactoryWithConfig(ctx, handler, *GetConfig(), nil)
}

// NewSipStreamFactoryWithConfig constructs a stream factory from immutable
// configuration and an optional instance-owned call registry query. Keeping the
// query at the composition boundary prevents TCP stream aging from reaching into
// package-global call state.
func NewSipStreamFactoryWithConfig(ctx context.Context, handler SIPMessageHandler, cfg Config, callActive func(string) bool) SIPStreamFactory {
	var bound *sipretention.Owner
	if provider, ok := handler.(interface{ SIPRetentionOwner() *sipretention.Owner }); ok {
		bound = provider.SIPRetentionOwner()
	}
	if cfg.SIPRetention == nil && bound != nil {
		cfg.SIPRetention = bound
	}
	cfg = WithSIPRetention(cfg)
	var bindError error
	if bound != cfg.SIPRetention {
		if binding, ok := handler.(interface {
			SetSIPRetention(*sipretention.Owner) error
		}); ok {
			bindError = binding.SetSIPRetention(cfg.SIPRetention)
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	config := cfg
	if bindError != nil {
		cancel()
		factory := &sipStreamFactory{ctx: ctx, cancel: cancel, config: &config, handler: handler, closed: 1, initializationError: bindError}
		factory.recordRetentionError(bindError)
		return factory
	}

	// Apply performance mode optimizations
	applyPerformanceModeOptimizations(&config)

	factory := &sipStreamFactory{
		ctx:               ctx,
		cancel:            cancel,
		config:            &config,
		streamLimit:       config.tcpStreamLimit,
		autoTuneBatchSize: config.TCPBatchSize,
		handler:           handler,
		callActive:        callActive,
		cleanupTicker:     time.NewTicker(config.TCPCleanupInterval),
	}

	// Start cleanup goroutine for resource management
	factory.allWorkers.Add(1)
	go factory.cleanupRoutine()

	// Start performance monitoring if enabled
	if config.TCPPerformanceMode != "memory" {
		factory.allWorkers.Add(1)
		go factory.performanceMonitor()
	}

	// Register for global monitoring
	RegisterTCPFactory(factory)

	return factory
}

func (f *sipStreamFactory) InitializationError() error { return f.initializationError }

// Shutdown gracefully shuts down the stream factory and waits for all goroutines to complete
func (f *sipStreamFactory) Shutdown() error {
	f.lifecycleMu.Lock()
	// Mark as closed before Wait so rearm cannot register another worker.
	if !atomic.CompareAndSwapInt32(&f.closed, 0, 1) {
		f.lifecycleMu.Unlock()
		return nil // Already closed
	}
	f.lifecycleMu.Unlock()

	// Cancel context to signal goroutines to stop
	f.cancel()

	// Stop cleanup ticker
	if f.cleanupTicker != nil {
		f.cleanupTicker.Stop()
	}

	// Wait for all background goroutines to complete
	f.allWorkers.Wait()
	return nil
}

// applyPerformanceModeOptimizations adjusts configuration based on performance mode
func applyPerformanceModeOptimizations(config *Config) {
	switch config.TCPPerformanceMode {
	case "throughput":
		// Optimize for high throughput
		if config.MaxGoroutines < 2000 {
			config.MaxGoroutines = 2000
		}
		if config.StreamQueueBuffer < 1000 {
			config.StreamQueueBuffer = 1000
		}
		config.TCPBatchSize = 64
		config.TCPBufferStrategy = "ring"

	case "latency":
		// Optimize for low latency
		config.TCPBatchSize = 1
		if config.MaxGoroutines < 500 {
			config.MaxGoroutines = 500
		}
		config.TCPBufferStrategy = "fixed"
		config.TCPLatencyOptimization = true

	case "memory":
		// Optimize for memory usage
		if config.MaxGoroutines > 100 {
			config.MaxGoroutines = 100
		}
		if config.StreamQueueBuffer > 50 {
			config.StreamQueueBuffer = 50
		}
		config.TCPBufferStrategy = "adaptive"
		config.MemoryOptimization = true

	default: // "balanced"
		// Keep default balanced settings
		config.TCPBatchSize = 32
		config.TCPBufferStrategy = "adaptive"
	}
}

// cleanupRoutine performs periodic cleanup of resources
func (f *sipStreamFactory) cleanupRoutine() {
	defer f.allWorkers.Done()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.cleanupTicker.C:
			// Clean up old TCP buffers
			cleanupOldTCPBuffers(f.config.TCPBufferMaxAge)

			// Perform memory optimization if enabled
			if f.config.MemoryOptimization {
				f.performMemoryOptimization()
			}
		}
	}
}

func (f *sipStreamFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	// Keep worker registration ordered before Shutdown starts Wait.
	f.lifecycleMu.Lock()
	defer f.lifecycleMu.Unlock()
	if atomic.LoadInt32(&f.closed) != 0 {
		return nil
	}

	// bufferedSIPStream uses a BUFFERED channel with non-blocking sends so
	// ReassembledSG() NEVER blocks the packet capture loop - data is dropped only
	// if the buffer is full. This guarantees the capture loop always continues.

	// voip.max_streams caps admitted buffered TCP connections (0 = unlimited).
	// Both SIP directions share one admission slot. Beyond the cap, new
	// connections are refused without retaining a reassembly entry.
	// Reserve the slot atomically across capture domains, shards and rearm attempts.
	current, reserved := f.reserveStreamSlot()
	if !reserved {
		tcpStreamMetrics.mu.Lock()
		// Count each refused admission attempt, including retries of a tuple.
		// Other legacy droppedStreams updates retain their existing semantics.
		tcpStreamMetrics.droppedStreams++
		tcpStreamMetrics.mu.Unlock()
		f.logStreamLimit(current)
		return nil
	}
	rollbackRetention := func(err error) reassembly.Stream {
		f.releaseStreamSlot()
		f.recordRetentionError(err)
		return nil
	}

	// Log if we're over the soft limit (for monitoring, not enforcement).
	if current > int64(f.config.MaxGoroutines) {
		f.logGoroutineLimit()
	}

	replay := false
	var callSource pipeline.SourceProvenance
	if ac != nil {
		for _, value := range ac.GetCaptureInfo().AncillaryData {
			if source, ok := value.(pipeline.SourceProvenance); ok {
				replay = source.Kind == pipeline.SourcePCAPReplay
				callSource = source
				break
			}
		}
	}
	payload, metadata := sipFixedStreamCosts()
	// Both directions and the native connection borrow these immutable keys
	// for one joined lifetime. The fixed descriptor cost excludes text backing.
	_, contextBytes, contextOK := sipContextCosts(callSource)
	if !contextOK {
		return rollbackRetention(sipretention.ErrTooLarge)
	}
	// The SourceProvenance descriptor is already included in the stream cost.
	textBytes := contextBytes - uint64(unsafe.Sizeof(callSource))
	if scoped, ok := ac.(reassembly.StreamNamespaceProvider); ok {
		namespaceBytes := uint64(len(scoped.ReassemblyNamespace()))
		if namespaceBytes > math.MaxUint64-textBytes {
			return rollbackRetention(sipretention.ErrTooLarge)
		}
		textBytes += namespaceBytes
	}
	if textBytes > math.MaxUint64-metadata {
		return rollbackRetention(sipretention.ErrTooLarge)
	}
	metadata += textBytes
	retention, err := f.retentionOwner().TryReserve(payload, metadata)
	if err != nil {
		return rollbackRetention(err)
	}
	first, err := retention.Retain()
	if err != nil {
		retention.Release()
		return rollbackRetention(err)
	}
	second, err := retention.Retain()
	if err != nil {
		first.Release()
		retention.Release()
		return rollbackRetention(err)
	}
	detector := NewCallIDDetector()

	// Update metrics
	tcpStreamMetrics.mu.Lock()
	atomic.AddInt64(&tcpStreamMetrics.activeStreams, 1)
	tcpStreamMetrics.totalStreamsCreated++
	tcpStreamMetrics.mu.Unlock()

	// Create buffered stream - starts processing goroutine immediately
	// but Reassembled() never blocks due to buffered channel
	// Pass both network flow (IPs) and transport flow (ports) to construct proper endpoints
	stream := newBufferedSIPStreamWithSource(f.ctx, f, detector, net, transport, replay, callSource, retention, first, second)
	if stream == nil {
		f.releaseStreamSlot()
		atomic.AddInt64(&tcpStreamMetrics.activeStreams, -1)
		detector.Close()
		return nil
	}
	return stream
}

// reserveStreamSlot returns the local worker count on admission and the count
// at the enforcing limit on refusal.
func (f *sipStreamFactory) reserveStreamSlot() (int64, bool) {
	if f.streamLimit != nil {
		if current, reserved := f.streamLimit.reserve(); !reserved {
			return current, false
		}
		return atomic.AddInt64(&f.activeGoroutines, 1), true
	}
	limit := int64(f.config.MaxStreams)
	for {
		current := atomic.LoadInt64(&f.activeGoroutines)
		if limit > 0 && current >= limit {
			return current, false
		}
		if atomic.CompareAndSwapInt64(&f.activeGoroutines, current, current+1) {
			return current + 1, true
		}
	}
}

func (f *sipStreamFactory) releaseStreamSlot() {
	atomic.AddInt64(&f.activeGoroutines, -1)
	if f.streamLimit != nil {
		f.streamLimit.active.Add(-1)
	}
}

// GetActiveGoroutines is a legacy name for the number of admitted buffered
// TCP SIP connections. Both direction readers share one admission slot.
func (f *sipStreamFactory) GetActiveGoroutines() int64 {
	return atomic.LoadInt64(&f.activeGoroutines)
}

// GetMaxGoroutines returns the advisory stream-worker threshold.
func (f *sipStreamFactory) GetMaxGoroutines() int64 {
	f.configMutex.RLock()
	defer f.configMutex.RUnlock()
	return int64(f.config.MaxGoroutines)
}

func (f *sipStreamFactory) Close() {
	f.lifecycleMu.Lock()
	// Order worker registration before the Wait below.
	if !atomic.CompareAndSwapInt32(&f.closed, 0, 1) {
		f.lifecycleMu.Unlock()
		return // Already closed
	}
	f.lifecycleMu.Unlock()

	// Cancel context to stop all goroutines
	f.cancel()

	// Stop cleanup ticker
	f.cleanupTicker.Stop()

	// Wait for all background workers to finish
	f.allWorkers.Wait()

	// Log remaining metrics
	tcpStreamMetrics.mu.Lock()
	if tcpStreamMetrics.queuedStreams > 0 {
		tcpStreamMetrics.droppedStreams += tcpStreamMetrics.queuedStreams
		tcpStreamMetrics.queuedStreams = 0
	}
	tcpStreamMetrics.mu.Unlock()

	logger.Info("TCP stream factory closed")
}
