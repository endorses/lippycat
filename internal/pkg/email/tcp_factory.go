package email

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// smtpStreamFactory manages TCP stream creation for SMTP.
type smtpStreamFactory struct {
	resources               *mailReaderOwner
	ctx                     context.Context
	cancel                  context.CancelFunc
	activeGoroutines        int64
	maxGoroutines           int
	handler                 SMTPMessageHandler
	cleanupTicker           *time.Ticker
	allWorkers              sync.WaitGroup
	workers                 *emailWorkerLifecycle
	maxPendingBytes         int
	parserRetentionRequired bool

	// Track server ports to determine direction
	serverPorts map[uint16]bool
	portsMu     sync.RWMutex

	// Body capture configuration
	captureBody bool
	maxBodySize int
}

// SMTPStreamFactoryConfig holds configuration for the factory.
type SMTPStreamFactoryConfig struct {
	// LiveObservationNow supplies native hunter retention time. File passes use recorded progress.
	LiveObservationNow func() time.Time

	ReaderResources ReaderResourceConfig
	HunterBuffer    MailBufferConfig // Hunter-owned raw session retention; unused by standalone readers.
	MaxGoroutines   int
	MaxPendingBytes int // Maximum pending parser frame/transaction bytes; 0 = default 1 MiB.
	CleanupInterval time.Duration
	ServerPorts     []uint16
	CaptureBody     bool // Enable body content capture
	MaxBodySize     int  // Maximum body size to capture (bytes), 0 = default 64KB
}

// DefaultSMTPStreamFactoryConfig returns default configuration.
func DefaultSMTPStreamFactoryConfig() SMTPStreamFactoryConfig {
	return SMTPStreamFactoryConfig{
		MaxGoroutines:   1000,
		CleanupInterval: 30 * time.Second,
		ServerPorts:     DefaultSMTPPorts,
	}
}

type SMTPStreamFactory interface {
	reassembly.StreamFactory
	Shutdown() error
}

// NewSMTPStreamFactory creates a new SMTP stream factory.
func NewSMTPStreamFactory(ctx context.Context, handler SMTPMessageHandler, config SMTPStreamFactoryConfig) SMTPStreamFactory {
	f, err := NewSMTPStreamFactoryChecked(ctx, handler, config)
	if err != nil {
		logger.Error("Invalid mail reader configuration", "error", err)
	}
	return f
}

func NewSMTPStreamFactoryChecked(ctx context.Context, handler SMTPMessageHandler, config SMTPStreamFactoryConfig) (SMTPStreamFactory, error) {
	resources, err := newMailReaderOwner(config.ReaderResources)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)

	if config.MaxGoroutines <= 0 {
		config.MaxGoroutines = 1000
	}
	if config.CleanupInterval <= 0 {
		config.CleanupInterval = 30 * time.Second
	}
	if len(config.ServerPorts) == 0 {
		config.ServerPorts = DefaultSMTPPorts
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
	factory := &smtpStreamFactory{
		resources:       resources,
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

	return factory, nil
}

// New creates a new SMTP stream (implements reassembly.StreamFactory).
func (f *smtpStreamFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	return f.resources.connection(f.workers, net, transport, mailReaderFactoryOptions{protocol: "SMTP", ctx: f.ctx, limit: f.maxPendingBytes, server: f.isServerPort, smtp: f.handler, captureBody: f.captureBody, bodyLimit: f.maxBodySize})
}

func (f *smtpStreamFactory) ReaderStats() ReaderStats {
	if f == nil {
		return ReaderStats{}
	}
	return f.resources.snapshot()
}

// isServerPort checks if a port is configured as a server port.
func (f *smtpStreamFactory) isServerPort(port uint16) bool {
	f.portsMu.RLock()
	defer f.portsMu.RUnlock()
	return f.serverPorts[port]
}

// createSessionID creates a unique session ID from flows.
func createSessionID(net, transport gopacket.Flow) string {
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
func (f *smtpStreamFactory) cleanupRoutine() {
	defer f.allWorkers.Done()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.cleanupTicker.C:
			// Log statistics periodically
			active := atomic.LoadInt64(&f.activeGoroutines)
			if active > 0 {
				logger.Debug("SMTP stream stats",
					"active_streams", active,
					"max_goroutines", f.maxGoroutines)
			}
		}
	}
}

// Close shuts down the factory and joins all owned readers and workers.
func (f *smtpStreamFactory) Close() {
	if err := f.Shutdown(); err != nil {
		logger.Error("Failed to shut down SMTP factory", "error", err)
	}
}
func (f *smtpStreamFactory) Shutdown() error {
	if f == nil {
		return nil
	}
	f.workers.shutdown(func() { f.cancel(); f.cleanupTicker.Stop() })
	f.allWorkers.Wait()
	f.resources.close()
	return nil
}

// GetActiveGoroutines returns the current number of active goroutines.
func (f *smtpStreamFactory) GetActiveGoroutines() int64 {
	return atomic.LoadInt64(&f.activeGoroutines)
}

// GetMaxGoroutines returns the maximum number of goroutines allowed.
func (f *smtpStreamFactory) GetMaxGoroutines() int {
	return f.maxGoroutines
}
