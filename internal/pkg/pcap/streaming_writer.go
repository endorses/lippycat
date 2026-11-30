package pcap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/pcapgo"
)

// FilterFunc defines a filter function for packets
// Return true to write the packet, false to skip
type FilterFunc func(types.PacketDisplay) bool

// StreamingWriter is an asynchronous PCAP writer for live capture
// Writes packets in background goroutine with periodic sync to disk
// Best for: Live capture, remote capture, long-running saves
type StreamingWriter struct {
	config         Config
	file           *os.File
	writer         *pcapgo.Writer
	packetChan     chan types.PacketDisplay
	filterFunc     FilterFunc
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	mu             sync.Mutex
	admissionMu    sync.Mutex // Serializes admission with channel closure, independently of file I/O.
	closed         bool
	closeDone      chan struct{}
	closeErr       error
	syncTicker     *time.Ticker
	errorMu        sync.Mutex
	admissionError error // Rejected records stop admission without discarding the queued prefix.
	recordError    error // I/O or queued-record failure stops further writes.
	packetCount    int64
	droppedCount   int64
}

// NewStreamingWriter creates a new streaming PCAP writer
// filterFunc is optional - pass nil to write all packets
func NewStreamingWriter(config Config, filterFunc FilterFunc) (*StreamingWriter, error) {
	if config.FilePath == "" {
		return nil, fmt.Errorf("file path cannot be empty")
	}

	// Apply defaults
	if config.LinkType == 0 && !config.LinkTypeKnown {
		config.LinkType = DefaultConfig().LinkType
	}
	if config.Snaplen == 0 {
		config.Snaplen = DefaultConfig().Snaplen
	}
	if config.SyncInterval == 0 {
		config.SyncInterval = DefaultConfig().SyncInterval
	}
	if config.BufferSize == 0 {
		config.BufferSize = DefaultConfig().BufferSize
	}

	// Create file
	file, err := os.Create(config.FilePath)
	if err != nil {
		return nil, fmt.Errorf("failed to create PCAP file: %w", err)
	}

	// Create PCAP writer
	pcapWriter := pcapgo.NewWriterNanos(file)
	if err := pcapWriter.WriteFileHeader(config.Snaplen, config.LinkType); err != nil {
		if closeErr := file.Close(); closeErr != nil {
			logger.Error("Failed to close file during error cleanup", "error", closeErr, "file", config.FilePath)
		}
		return nil, fmt.Errorf("failed to write PCAP header: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	w := &StreamingWriter{
		config:     config,
		closeDone:  make(chan struct{}),
		file:       file,
		writer:     pcapWriter,
		packetChan: make(chan types.PacketDisplay, config.BufferSize),
		filterFunc: filterFunc,
		ctx:        ctx,
		cancel:     cancel,
		syncTicker: time.NewTicker(config.SyncInterval),
	}

	// Start write loop
	w.wg.Add(1)
	go w.writeLoop()

	logger.Info("Created streaming PCAP writer",
		"file", config.FilePath,
		"link_type", config.LinkType,
		"snaplen", config.Snaplen,
		"buffer_size", config.BufferSize,
		"sync_interval", config.SyncInterval,
		"has_filter", filterFunc != nil)

	return w, nil
}

// ErrWriteBufferFull reports a transient asynchronous queue overflow.
var ErrWriteBufferFull = errors.New("write buffer full, packet dropped")

// WritePacket writes a packet to the PCAP file (non-blocking)
// Packets are queued and written asynchronously by background goroutine
func (w *StreamingWriter) WritePacket(pkt types.PacketDisplay) error {
	w.admissionMu.Lock()
	defer w.admissionMu.Unlock()
	if w.closed {
		return fmt.Errorf("writer is closed")
	}

	w.errorMu.Lock()
	terminal := errors.Join(w.admissionError, w.recordError)
	w.errorMu.Unlock()
	if terminal != nil {
		return terminal
	}

	// Apply filter if set
	if w.filterFunc != nil && !w.filterFunc(pkt) {
		return nil // Packet filtered out
	}

	if err := ValidatePacketDisplay(pkt, w.config); err != nil {
		if pkt.FileFacts != nil {
			w.errorMu.Lock()
			if w.admissionError == nil {
				w.admissionError = err
			}
			w.errorMu.Unlock()
		}
		return err
	}
	select {
	case w.packetChan <- pkt:
		return nil
	case <-w.ctx.Done():
		return fmt.Errorf("writer context cancelled")
	default:
		// Channel full - drop packet
		dropped := atomic.AddInt64(&w.droppedCount, 1)
		if dropped%100 == 0 {
			logger.Warn("Packets dropped due to full write buffer",
				"total_dropped", dropped,
				"file", w.config.FilePath)
		}
		return ErrWriteBufferFull
	}
}

// writeLoop is the main packet writing goroutine
func (w *StreamingWriter) writeLoop() {
	defer w.wg.Done()

	for {
		select {
		case pkt, ok := <-w.packetChan:
			if !ok {
				// Channel closed
				return
			}

			// Write packet
			if err := w.writePacketToFile(pkt); err != nil {
				logger.Error("Failed to write packet",
					"error", err,
					"file", w.config.FilePath)
				// Continue writing despite errors
			}

		case <-w.syncTicker.C:
			// Periodic sync
			w.mu.Lock()
			if w.file != nil {
				if err := w.file.Sync(); err != nil {
					logger.Warn("Failed to sync PCAP file",
						"error", err,
						"file", w.config.FilePath)
				}
			}
			w.mu.Unlock()

		case <-w.ctx.Done():
			// Context cancelled - drain remaining packets
			w.drainPackets()
			return
		}
	}
}

// writePacketToFile writes a single packet to the file
func (w *StreamingWriter) writePacketToFile(pkt types.PacketDisplay) (err error) {
	w.mu.Lock()
	defer func() {
		w.errorMu.Lock()
		if err != nil && w.recordError == nil {
			w.recordError = err
		}
		w.errorMu.Unlock()
		w.mu.Unlock()
	}()
	w.errorMu.Lock()
	terminal := w.recordError
	w.errorMu.Unlock()
	if terminal != nil {
		return terminal
	}

	// Convert PacketDisplay to gopacket format
	ci, rawData, err := PacketDisplayToGopacket(pkt)
	if errors.Is(err, ErrNoRawData) {
		return nil
	}
	if err != nil {
		return err
	}

	if err := ValidatePacketDisplay(pkt, w.config); err != nil {
		return err
	}
	// Write packet
	if err := w.writer.WritePacket(ci, rawData); err != nil {
		return fmt.Errorf("failed to write packet: %w", err)
	}

	atomic.AddInt64(&w.packetCount, 1)
	return nil
}

// drainPackets drains any remaining packets in the channel
func (w *StreamingWriter) drainPackets() {
	for {
		select {
		case pkt, ok := <-w.packetChan:
			if !ok {
				return
			}
			if err := w.writePacketToFile(pkt); err != nil {
				logger.Warn("Failed to write packet during drain",
					"error", err,
					"file", w.config.FilePath)
			}
		default:
			// No more packets
			return
		}
	}
}

// Close closes the writer and flushes all pending packets
func (w *StreamingWriter) Close() error {
	w.admissionMu.Lock()
	if w.closed {
		done := w.closeDone
		w.admissionMu.Unlock()
		<-done
		return w.closeErr
	}
	w.closed = true
	w.cancel()
	close(w.packetChan)
	w.admissionMu.Unlock()

	// Every caller observes actual queue drain and file closure, including
	// callers that arrive while another Close is already joining the worker.
	w.closeErr = w.closeFile()
	close(w.closeDone)
	return w.closeErr
}

func (w *StreamingWriter) closeFile() error {
	logger.Info("Closing streaming PCAP writer", "file", w.config.FilePath)

	// Wait for write loop to finish
	w.wg.Wait()

	// Stop sync ticker
	w.syncTicker.Stop()

	// Close file
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			logger.Warn("Failed to sync PCAP file",
				"error", err,
				"file", w.config.FilePath)
		}
		if err := w.file.Close(); err != nil {
			return fmt.Errorf("failed to close PCAP file: %w", err)
		}
		w.file = nil
	}

	logger.Info("Closed streaming PCAP writer",
		"file", w.config.FilePath,
		"packets", w.packetCount,
		"dropped", w.droppedCount)

	w.errorMu.Lock()
	defer w.errorMu.Unlock()
	return errors.Join(w.admissionError, w.recordError)
}

// PacketCount returns the number of packets written
func (w *StreamingWriter) PacketCount() int {
	return int(atomic.LoadInt64(&w.packetCount))
}

// FilePath returns the path to the PCAP file
func (w *StreamingWriter) FilePath() string {
	return w.config.FilePath
}

// DroppedCount returns the number of packets dropped due to full buffer
func (w *StreamingWriter) DroppedCount() int64 {
	return atomic.LoadInt64(&w.droppedCount)
}
