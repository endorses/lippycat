//go:build cli || all

package email

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// EmailMessageHandler receives complete messages from every supported email protocol.
type EmailMessageHandler interface {
	SMTPMessageHandler
	IMAPMessageHandler
	POP3MessageHandler
}

// MultiProtocolFactory routes TCP streams to the appropriate email protocol handler.
type MultiProtocolFactory struct {
	resources        *mailReaderOwner
	ctx              context.Context
	cancel           context.CancelFunc
	activeGoroutines int64
	maxGoroutines    int
	cleanupTicker    *time.Ticker
	allWorkers       sync.WaitGroup
	workers          *emailWorkerLifecycle

	// Protocol-specific handlers
	handler EmailMessageHandler

	// Port maps for protocol detection
	smtpPorts map[uint16]bool
	imapPorts map[uint16]bool
	pop3Ports map[uint16]bool

	// Configuration
	protocol        string
	captureBody     bool
	maxBodySize     int
	maxPendingBytes int
}

// MultiProtocolFactoryConfig holds configuration for the factory.
type MultiProtocolFactoryConfig struct {
	ReaderResources ReaderResourceConfig
	MaxGoroutines   int // Directional worker limit; 0 = default 3000.
	MaxPendingBytes int // Maximum pending parser frame/transaction bytes; 0 = default 1 MiB.
	Protocol        string
	CaptureBody     bool
	MaxBodySize     int
	SMTPPorts       map[uint16]bool
	IMAPPorts       map[uint16]bool
	POP3Ports       map[uint16]bool
}

// NewMultiProtocolFactory creates a new multi-protocol stream factory.
func NewMultiProtocolFactory(ctx context.Context, handler EmailMessageHandler, config MultiProtocolFactoryConfig) *MultiProtocolFactory {
	f, err := NewMultiProtocolFactoryChecked(ctx, handler, config)
	if err != nil {
		logger.Error("Invalid mail reader configuration", "error", err)
	}
	return f
}

func NewMultiProtocolFactoryChecked(ctx context.Context, handler EmailMessageHandler, config MultiProtocolFactoryConfig) (*MultiProtocolFactory, error) {
	resources, err := newMailReaderOwner(config.ReaderResources)
	if err != nil {
		return nil, err
	}
	// Preserve the former concrete handler argument's typed-nil behavior.
	if cli, ok := handler.(*cliEmailHandler); ok && cli == nil {
		handler = nil
	}
	ctx, cancel := context.WithCancel(ctx)

	maxGoroutines := config.MaxGoroutines
	if maxGoroutines <= 0 {
		maxGoroutines = 3000
	}
	maxPendingBytes := config.MaxPendingBytes
	if maxPendingBytes <= 0 {
		maxPendingBytes = DefaultMaxEmailPendingBytes
	}
	maxBodySize := config.MaxBodySize
	if maxBodySize <= 0 {
		maxBodySize = 64 * 1024
	}

	factory := &MultiProtocolFactory{
		resources:       resources,
		maxPendingBytes: maxPendingBytes,
		ctx:             ctx,
		cancel:          cancel,
		maxGoroutines:   maxGoroutines,
		cleanupTicker:   time.NewTicker(30 * time.Second),
		handler:         handler,
		smtpPorts:       config.SMTPPorts,
		imapPorts:       config.IMAPPorts,
		pop3Ports:       config.POP3Ports,
		protocol:        config.Protocol,
		captureBody:     config.CaptureBody,
		maxBodySize:     maxBodySize,
	}

	factory.workers = newEmailWorkerLifecycle(ctx, maxGoroutines, &factory.activeGoroutines)

	// Start cleanup routine
	factory.allWorkers.Add(1)
	go factory.cleanupRoutine()

	return factory, nil
}

// New creates a new stream based on the port (implements reassembly.StreamFactory).
func (f *MultiProtocolFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	src, dst := emailSourcePort(transport), emailSourcePort(transport.Reverse())
	protocol := f.detectProtocol(src, dst)
	if protocol == "" {
		return nil
	}
	return f.resources.connection(f.workers, net, transport, mailReaderFactoryOptions{protocol: protocol, ctx: f.ctx, limit: f.maxPendingBytes, server: f.isServerPort, smtp: f.handler, imap: f.handler, pop3: f.handler, captureBody: f.captureBody, bodyLimit: f.maxBodySize})
}

func (f *MultiProtocolFactory) ReaderStats() ReaderStats {
	if f == nil {
		return ReaderStats{}
	}
	return f.resources.snapshot()
}

func (f *MultiProtocolFactory) PageRetention() reassembly.PageRetention { return f.resources }

// detectProtocol determines the email protocol based on ports.
func (f *MultiProtocolFactory) detectProtocol(srcPort, dstPort uint16) string {
	// Check source port first (server response), then destination (client request)
	if f.smtpPorts[srcPort] || f.smtpPorts[dstPort] {
		return "SMTP"
	}
	if f.imapPorts[srcPort] || f.imapPorts[dstPort] {
		return "IMAP"
	}
	if f.pop3Ports[srcPort] || f.pop3Ports[dstPort] {
		return "POP3"
	}
	return ""
}

// isServerPort checks if a port is a known server port.
func (f *MultiProtocolFactory) isServerPort(port uint16) bool {
	return f.smtpPorts[port] || f.imapPorts[port] || f.pop3Ports[port]
}

// cleanupRoutine periodically performs cleanup tasks.
func (f *MultiProtocolFactory) cleanupRoutine() {
	defer f.allWorkers.Done()

	for {
		select {
		case <-f.ctx.Done():
			return
		case <-f.cleanupTicker.C:
			active := atomic.LoadInt64(&f.activeGoroutines)
			if active > 0 {
				logger.Debug("Email stream stats",
					"active_streams", active,
					"max_goroutines", f.maxGoroutines)
			}
		}
	}
}

// Close shuts down the factory.
func (f *MultiProtocolFactory) Close() {
	_ = f.Shutdown()
}

func (f *MultiProtocolFactory) Shutdown() error {
	if f == nil {
		return nil
	}
	f.workers.shutdown(func() { f.cancel(); f.cleanupTicker.Stop() })
	f.allWorkers.Wait()
	f.resources.close()
	return nil
}

// GetActiveGoroutines returns the current number of active goroutines.
func (f *MultiProtocolFactory) GetActiveGoroutines() int64 {
	return atomic.LoadInt64(&f.activeGoroutines)
}
