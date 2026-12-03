//go:build cli || hunter || tap || all

package http

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// HTTPMessageHandler processes HTTP messages after TCP reassembly.
type HTTPMessageHandler interface {
	// HandleHTTPMessage is called for each complete HTTP request or response.
	// Parameters:
	//   - metadata: parsed HTTP metadata
	//   - sessionID: session identifier for correlation
	//   - flow: network flow identifier
	HandleHTTPMessage(metadata *types.HTTPMetadata, sessionID string, flow gopacket.Flow)
}

// httpStreamFactory manages TCP stream creation for HTTP.
type httpStreamFactory struct {
	admissionMu      sync.Mutex
	readers          map[*capture.TCPStreamReader]struct{}
	controls         map[*nativeHTTPConnection]struct{}
	shutdownOnce     sync.Once
	shutdownDone     chan struct{}
	ctx              context.Context
	cancel           context.CancelFunc
	activeGoroutines int64
	maxGoroutines    int
	handler          HTTPMessageHandler
	cleanupTicker    *time.Ticker
	allWorkers       sync.WaitGroup
	streamWorkers    sync.WaitGroup
	closed           int32

	retirementChanged chan struct{} // Set only while a finite source waits for closed workers.

	// Track server ports to determine direction
	serverPorts map[uint16]bool
	portsMu     sync.RWMutex

	// Body capture configuration
	captureBody            bool
	maxBodySize            int
	maxHeaderBytes         int
	disableRequestMetadata bool
	// beforeRead is immutable before admission; tests can delay either worker.
	beforeRead func(bool)
}

// HTTPStreamFactoryConfig holds configuration for the factory.
type HTTPStreamFactoryConfig struct {
	MaxGoroutines   int
	CleanupInterval time.Duration
	ServerPorts     []uint16
	CaptureBody     bool // Enable body content capture
	MaxBodySize     int  // Maximum body size to capture (bytes), 0 = default 64KB
	MaxHeaderBytes  int  // Maximum start/header/trailer bytes per message; 0 = default 1 MiB.
	// DisableRequestMetadata hides request identity and timing on responses.
	// Capture-ordered method authority still governs HEAD and tunnel framing.
	DisableRequestMetadata bool
}

// DefaultMaxHTTPHeaderBytes follows the existing general application framing
// envelope, bounding retained HTTP metadata independently of streamed body size.
const DefaultMaxHTTPHeaderBytes = DefaultMaxHeaderBytes

// DefaultHTTPStreamFactoryConfig returns default configuration.
func DefaultHTTPStreamFactoryConfig() HTTPStreamFactoryConfig {
	return HTTPStreamFactoryConfig{
		MaxGoroutines:   1000,
		CleanupInterval: 30 * time.Second,
		ServerPorts:     DefaultHTTPPorts,
	}
}

// NewHTTPStreamFactory creates a new HTTP stream factory.
type HTTPStreamFactory interface {
	reassembly.StreamFactory
	Shutdown() error
}

func NewHTTPStreamFactory(ctx context.Context, handler HTTPMessageHandler, config HTTPStreamFactoryConfig) HTTPStreamFactory {
	ctx, cancel := context.WithCancel(ctx)

	if config.MaxGoroutines <= 0 {
		config.MaxGoroutines = 1000
	}
	if config.CleanupInterval <= 0 {
		config.CleanupInterval = 30 * time.Second
	}
	if len(config.ServerPorts) == 0 {
		config.ServerPorts = DefaultHTTPPorts
	}

	// Default max body size is 64KB
	maxBodySize := config.MaxBodySize
	if maxBodySize <= 0 {
		maxBodySize = 64 * 1024 // 64KB default
	}

	maxHeaders := config.MaxHeaderBytes
	if maxHeaders <= 0 {
		maxHeaders = DefaultMaxHTTPHeaderBytes
	}
	factory := &httpStreamFactory{
		readers:                make(map[*capture.TCPStreamReader]struct{}),
		controls:               make(map[*nativeHTTPConnection]struct{}),
		shutdownDone:           make(chan struct{}),
		maxHeaderBytes:         maxHeaders,
		disableRequestMetadata: config.DisableRequestMetadata,
		ctx:                    ctx,
		cancel:                 cancel,
		maxGoroutines:          config.MaxGoroutines,
		handler:                handler,
		cleanupTicker:          time.NewTicker(config.CleanupInterval),
		serverPorts:            make(map[uint16]bool),
		captureBody:            config.CaptureBody,
		maxBodySize:            maxBodySize,
	}

	// Initialize server ports map
	for _, port := range config.ServerPorts {
		factory.serverPorts[port] = true
	}

	// Start cleanup routine
	factory.allWorkers.Add(1)
	go factory.cleanupRoutine()

	return factory
}

// New creates a new HTTP stream (implements reassembly.StreamFactory).
func (f *httpStreamFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	sessionID := createHTTPSessionID(net, transport)
	source := transport.Src().Raw()
	firstIsServer := len(source) == 2 && f.isServerPort(uint16(source[0])<<8|uint16(source[1]))
	native := &nativeHTTPConnection{control: NewControlWithHeaderLimit(DefaultMaxHeaderBytes, f.maxHeaderBytes, firstIsServer), factory: f, firstIsServer: firstIsServer}
	if source, ok := ac.(HTTPStreamObserverContext); ok {
		native.observer = source.HTTPStreamObserver()
	}
	var retention func(reassembly.TCPFlowDirection) capture.TCPReaderRetention
	var readerFailure func(string)
	if provider, ok := native.observer.(HTTPReaderRetentionProvider); ok {
		retention = provider.NewHTTPReaderRetention
		readerFailure = func(string) {
			native.control.Fail()
			native.observer.FailHTTPStream()
		}
	}
	connection := capture.NewTCPStreamConnectionWithRetention(func(c *capture.TCPStreamConnection, direction reassembly.TCPFlowDirection) bool {
		f.admissionMu.Lock()
		defer f.admissionMu.Unlock()
		if atomic.LoadInt32(&f.closed) != 0 || f.ctx.Err() != nil || atomic.LoadInt64(&f.activeGoroutines) >= int64(f.maxGoroutines) {
			return false
		}
		// A stopped parser may leave a bounded request authority alive until
		// its source finishes. Those owners share the existing admission budget
		// even while no worker is running; reverse halves reuse their owner.
		if _, exists := f.controls[native]; !exists && len(f.controls) >= f.maxGoroutines {
			return false
		}
		// Admission is serialized with shutdown and reserves the same worker
		// budget for each direction before creating a pipe pump or worker.
		reader := c.NewHalf(direction)
		if reader == nil {
			return false
		}
		network, tcpFlow := net, transport
		if direction == reassembly.TCPDirServerToClient {
			network, tcpFlow = network.Reverse(), tcpFlow.Reverse()
		}
		isFromServer := firstIsServer
		if direction == reassembly.TCPDirServerToClient {
			isFromServer = !isFromServer
		}
		stream := createHTTPStream(reader, f.ctx, f, network, tcpFlow.Reverse(), isFromServer, sessionID)
		stream.control = native.control
		stream.native = native
		stream.direction = direction
		f.readers[reader] = struct{}{}
		if f.controls == nil {
			f.controls = make(map[*nativeHTTPConnection]struct{})
		}
		f.controls[native] = struct{}{}
		native.lifecycle.Lock()
		native.workers++
		native.lifecycle.Unlock()
		atomic.AddInt64(&f.activeGoroutines, 1)
		f.streamWorkers.Add(1)
		go func() {
			defer f.streamWorkers.Done()
			defer native.workerDone()
			defer func() { f.admissionMu.Lock(); delete(f.readers, reader); f.admissionMu.Unlock() }()
			if f.beforeRead != nil {
				f.beforeRead(isFromServer)
			}
			stream.run()
		}()
		return true
	}, retention, readerFailure)
	if connection == nil {
		return nil
	}
	native.lifecycle.Lock()
	native.TCPStreamConnection = connection
	native.lifecycle.Unlock()
	if f.ctx.Err() != nil {
		native.abort()
	}
	return native
}

// isServerPort checks if a port is configured as a server port.
func (f *httpStreamFactory) isServerPort(port uint16) bool {
	f.portsMu.RLock()
	defer f.portsMu.RUnlock()
	return f.serverPorts[port]
}

// createHTTPSessionID creates a unique session ID from flows.
func createHTTPSessionID(net, transport gopacket.Flow) string {
	// Normalize to smaller IP first for consistent ID
	srcIP := net.Src().String()
	dstIP := net.Dst().String()
	srcPort := transport.Src().String()
	dstPort := transport.Dst().String()

	if srcIP > dstIP || (srcIP == dstIP && srcPort > dstPort) {
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}

	return fmt.Sprintf("%s:%s-%s:%s", srcIP, srcPort, dstIP, dstPort)
}

// cleanupRoutine periodically performs cleanup tasks.
func (f *httpStreamFactory) cleanupRoutine() {
	defer f.allWorkers.Done()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.cleanupTicker.C:
			// Log statistics periodically
			active := atomic.LoadInt64(&f.activeGoroutines)
			if active > 0 {
				logger.Debug("HTTP stream stats",
					"active_streams", active,
					"max_goroutines", f.maxGoroutines)
			}
		}
	}
}

// Close shuts down the factory.
func (f *httpStreamFactory) Close() {
	_ = f.Shutdown()
}

// closeAdmission also protects replay's drain-before-cancel boundary: no worker
// can call WaitGroup.Add once the drain starts.
func (f *httpStreamFactory) closeAdmission() {
	f.admissionMu.Lock()
	atomic.StoreInt32(&f.closed, 1)
	f.admissionMu.Unlock()
}

func (f *httpStreamFactory) Shutdown() error {
	f.shutdownOnce.Do(func() {
		f.closeAdmission()
		f.cancel()
		f.cleanupTicker.Stop()
		f.admissionMu.Lock()
		readers := make([]*capture.TCPStreamReader, 0, len(f.readers))
		for reader := range f.readers {
			readers = append(readers, reader)
		}
		controls := make([]*nativeHTTPConnection, 0, len(f.controls))
		for owner := range f.controls {
			controls = append(controls, owner)
		}
		f.admissionMu.Unlock()
		for _, owner := range controls {
			owner.abort()
		}
		for _, reader := range readers {
			if err := reader.Close(); err != nil {
				logger.Error("Failed to close HTTP reader", "operation", "shutdown", "error", err)
			}
		}
		f.allWorkers.Wait()
		f.streamWorkers.Wait()
		for _, owner := range controls {
			owner.endObserver()
		}
		f.admissionMu.Lock()
		clear(f.controls)
		f.admissionMu.Unlock()
		logger.Info("HTTP stream factory closed")
		close(f.shutdownDone)
	})
	<-f.shutdownDone
	return nil
}

// GetActiveGoroutines returns the current number of active goroutines.
func (f *httpStreamFactory) GetActiveGoroutines() int64 {
	return atomic.LoadInt64(&f.activeGoroutines)
}

// GetMaxGoroutines returns the maximum number of goroutines allowed.
func (f *httpStreamFactory) GetMaxGoroutines() int {
	return f.maxGoroutines
}
