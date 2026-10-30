package email

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// pop3StreamFactory manages TCP stream creation for POP3.
type pop3StreamFactory struct {
	ctx              context.Context
	cancel           context.CancelFunc
	activeGoroutines int64
	maxGoroutines    int
	handler          POP3MessageHandler
	cleanupTicker    *time.Ticker
	allWorkers       sync.WaitGroup
	workers          *emailWorkerLifecycle
	maxPendingBytes  int

	// Track server ports to determine direction
	serverPorts map[uint16]bool
	portsMu     sync.RWMutex

	// Body capture configuration
	captureBody bool
	maxBodySize int
}

// POP3StreamFactoryConfig holds configuration for the factory.
type POP3StreamFactoryConfig struct {
	MaxGoroutines   int
	MaxPendingBytes int // Maximum pending parser frame/transaction bytes; 0 = default 1 MiB.
	CleanupInterval time.Duration
	ServerPorts     []uint16
	CaptureBody     bool // Enable body content capture
	MaxBodySize     int  // Maximum body size to capture (bytes), 0 = default 64KB
}

// DefaultPOP3StreamFactoryConfig returns default configuration.
func DefaultPOP3StreamFactoryConfig() POP3StreamFactoryConfig {
	return POP3StreamFactoryConfig{
		MaxGoroutines:   1000,
		CleanupInterval: 30 * time.Second,
		ServerPorts:     DefaultPOP3Ports,
	}
}

// NewPOP3StreamFactory creates a new POP3 stream factory.
func NewPOP3StreamFactory(ctx context.Context, handler POP3MessageHandler, config POP3StreamFactoryConfig) reassembly.StreamFactory {
	ctx, cancel := context.WithCancel(ctx)

	if config.MaxGoroutines <= 0 {
		config.MaxGoroutines = 1000
	}
	if config.CleanupInterval <= 0 {
		config.CleanupInterval = 30 * time.Second
	}
	if len(config.ServerPorts) == 0 {
		config.ServerPorts = DefaultPOP3Ports
	}

	// Default max body size is 64KB
	maxBodySize := config.MaxBodySize
	if maxBodySize <= 0 {
		maxBodySize = 64 * 1024 // 64KB default
	}

	maxPendingBytes := config.MaxPendingBytes
	if maxPendingBytes <= 0 {
		maxPendingBytes = DefaultMaxEmailPendingBytes
	}
	factory := &pop3StreamFactory{
		maxPendingBytes: maxPendingBytes,
		ctx:             ctx,
		cancel:          cancel,
		maxGoroutines:   config.MaxGoroutines,
		handler:         handler,
		cleanupTicker:   time.NewTicker(config.CleanupInterval),
		serverPorts:     make(map[uint16]bool),
		captureBody:     config.CaptureBody,
		maxBodySize:     maxBodySize,
	}

	factory.workers = newEmailWorkerLifecycle(ctx, config.MaxGoroutines, &factory.activeGoroutines)

	// Initialize server ports map
	for _, port := range config.ServerPorts {
		factory.serverPorts[port] = true
	}

	// Start cleanup routine
	factory.allWorkers.Add(1)
	go factory.cleanupRoutine()

	return factory
}

// New creates a new POP3 stream (implements reassembly.StreamFactory).
func (f *pop3StreamFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	sessionID := createSessionID(net, transport)
	session := &pop3Session{}
	connection := f.workers.connection(func(reader *capture.TCPStreamReader, dir reassembly.TCPFlowDirection) func() {
		network, tcpFlow := emailDirectionalFlows(net, transport, dir)
		stream := createPOP3Stream(reader, f.ctx, f, network, tcpFlow.Reverse(), f.isServerPort(emailSourcePort(tcpFlow)), sessionID)
		stream.session = session
		return stream.run
	})
	if connection == nil {
		return nil
	}
	return newPOP3Connection(connection.(*capture.TCPStreamConnection), session, f.isServerPort(emailSourcePort(transport)), f.maxPendingBytes)
}

// isServerPort checks if a port is configured as a server port.
func (f *pop3StreamFactory) isServerPort(port uint16) bool {
	f.portsMu.RLock()
	defer f.portsMu.RUnlock()
	return f.serverPorts[port]
}

// cleanupRoutine periodically performs cleanup tasks.
func (f *pop3StreamFactory) cleanupRoutine() {
	defer f.allWorkers.Done()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.cleanupTicker.C:
			// Log statistics periodically
			active := atomic.LoadInt64(&f.activeGoroutines)
			if active > 0 {
				logger.Debug("POP3 stream stats",
					"active_streams", active,
					"max_goroutines", f.maxGoroutines)
			}
		}
	}
}

// Close shuts down the factory and joins all owned readers and workers.
func (f *pop3StreamFactory) Close() {
	if err := f.Shutdown(); err != nil {
		logger.Error("Failed to shut down POP3 factory", "error", err)
	}
}
func (f *pop3StreamFactory) Shutdown() error {
	f.workers.shutdown(func() { f.cancel(); f.cleanupTicker.Stop() })
	f.allWorkers.Wait()
	return nil
}

// GetActiveGoroutines returns the current number of active goroutines.
func (f *pop3StreamFactory) GetActiveGoroutines() int64 {
	return atomic.LoadInt64(&f.activeGoroutines)
}

// GetMaxGoroutines returns the maximum number of goroutines allowed.
func (f *pop3StreamFactory) GetMaxGoroutines() int {
	return f.maxGoroutines
}
