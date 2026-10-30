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

// imapStreamFactory manages TCP stream creation for IMAP.
type imapStreamFactory struct {
	ctx              context.Context
	cancel           context.CancelFunc
	activeGoroutines int64
	maxGoroutines    int
	handler          IMAPMessageHandler
	cleanupTicker    *time.Ticker
	allWorkers       sync.WaitGroup
	workers          *emailWorkerLifecycle
	maxPendingBytes  int

	// Track server ports to determine direction
	serverPorts map[uint16]bool
	portsMu     sync.RWMutex
}

// IMAPStreamFactoryConfig holds configuration for the factory.
type IMAPStreamFactoryConfig struct {
	MaxGoroutines   int
	MaxPendingBytes int // Maximum pending parser frame/transaction bytes; 0 = default 1 MiB.
	CleanupInterval time.Duration
	ServerPorts     []uint16
}

// DefaultIMAPStreamFactoryConfig returns default configuration.
func DefaultIMAPStreamFactoryConfig() IMAPStreamFactoryConfig {
	return IMAPStreamFactoryConfig{
		MaxGoroutines:   1000,
		CleanupInterval: 30 * time.Second,
		ServerPorts:     DefaultIMAPPorts,
	}
}

// NewIMAPStreamFactory creates a new IMAP stream factory.
func NewIMAPStreamFactory(ctx context.Context, handler IMAPMessageHandler, config IMAPStreamFactoryConfig) reassembly.StreamFactory {
	ctx, cancel := context.WithCancel(ctx)

	if config.MaxGoroutines <= 0 {
		config.MaxGoroutines = 1000
	}
	if config.CleanupInterval <= 0 {
		config.CleanupInterval = 30 * time.Second
	}
	if len(config.ServerPorts) == 0 {
		config.ServerPorts = DefaultIMAPPorts
	}

	maxPendingBytes := config.MaxPendingBytes
	if maxPendingBytes <= 0 {
		maxPendingBytes = DefaultMaxEmailPendingBytes
	}
	factory := &imapStreamFactory{
		maxPendingBytes: maxPendingBytes,
		ctx:             ctx,
		cancel:          cancel,
		maxGoroutines:   config.MaxGoroutines,
		handler:         handler,
		cleanupTicker:   time.NewTicker(config.CleanupInterval),
		serverPorts:     make(map[uint16]bool),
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

// New creates a new IMAP stream (implements reassembly.StreamFactory).
func (f *imapStreamFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	sessionID := createSessionID(net, transport)
	return f.workers.connection(func(reader *capture.TCPStreamReader, dir reassembly.TCPFlowDirection) func() {
		network, tcpFlow := emailDirectionalFlows(net, transport, dir)
		stream := createIMAPStream(reader, f.ctx, f, network, tcpFlow.Reverse(), f.isServerPort(emailSourcePort(tcpFlow)), sessionID)
		return stream.run
	})
}

// isServerPort checks if a port is configured as a server port.
func (f *imapStreamFactory) isServerPort(port uint16) bool {
	f.portsMu.RLock()
	defer f.portsMu.RUnlock()
	return f.serverPorts[port]
}

// cleanupRoutine periodically performs cleanup tasks.
func (f *imapStreamFactory) cleanupRoutine() {
	defer f.allWorkers.Done()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.cleanupTicker.C:
			// Log statistics periodically
			active := atomic.LoadInt64(&f.activeGoroutines)
			if active > 0 {
				logger.Debug("IMAP stream stats",
					"active_streams", active,
					"max_goroutines", f.maxGoroutines)
			}
		}
	}
}

// Close shuts down the factory and joins all owned readers and workers.
func (f *imapStreamFactory) Close() {
	if err := f.Shutdown(); err != nil {
		logger.Error("Failed to shut down IMAP factory", "error", err)
	}
}
func (f *imapStreamFactory) Shutdown() error {
	f.workers.shutdown(func() { f.cancel(); f.cleanupTicker.Stop() })
	f.allWorkers.Wait()
	return nil
}

// GetActiveGoroutines returns the current number of active goroutines.
func (f *imapStreamFactory) GetActiveGoroutines() int64 {
	return atomic.LoadInt64(&f.activeGoroutines)
}

// GetMaxGoroutines returns the maximum number of goroutines allowed.
func (f *imapStreamFactory) GetMaxGoroutines() int {
	return f.maxGoroutines
}
