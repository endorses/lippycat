package pcap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	pcaputil "github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// Writer manages asynchronous PCAP file writing
type Writer struct {
	file   *os.File
	writer *pcapgo.Writer

	writeQueue chan writeRequest
	writerWg   sync.WaitGroup
	stateMu    sync.Mutex
	started    bool
	stopped    bool
	fileClosed bool
	stopDone   chan struct{}

	writeErrors     atomic.Uint64 // Total write errors
	consecErrors    atomic.Uint64 // Consecutive write errors
	lastErrorLogged atomic.Int64  // Timestamp of last error log

	queuedLinkKnown bool
	queuedLinkType  layers.LinkType
	queuedExactLink bool
	fileLinkType    layers.LinkType

	headerWritten bool   // Whether the PCAP file header has been written
	flushedErrors uint64 // writer-worker owned; cumulative errors acknowledged by a boundary
}

type writeRequest struct {
	packets []*data.CapturedPacket
	flushed chan error
}

// NewWriter creates a new PCAP writer
func NewWriter(filePath string) (*Writer, error) {
	logger.Info("Initializing async PCAP writer", "file", filePath)

	// Create file with restrictive permissions (owner read/write only)
	// #nosec G304 - filePath is controlled by admin via config
	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to create PCAP file: %w", err)
	}

	pcapWriter := pcapgo.NewWriterNanos(file)

	// Defer writing the PCAP file header until the first packet arrives,
	// so we can use its actual link type instead of assuming Ethernet.
	w := &Writer{
		file:       file,
		writer:     pcapWriter,
		writeQueue: make(chan writeRequest, constants.PCAPWriteQueueBuffer),
		stopDone:   make(chan struct{}),
	}

	logger.Info("Async PCAP writer initialized", "file", filePath)
	return w, nil
}

// Start begins the async write worker
func (w *Writer) Start(_ context.Context) {
	w.stateMu.Lock()
	if w.started || w.stopped {
		w.stateMu.Unlock()
		return
	}
	w.started = true

	// Start single writer goroutine
	// Note: PCAP writes are inherently serial (file format requires sequential writes)
	// Multiple workers would just compete for mutex with no benefit
	w.writerWg.Add(1)
	go w.writeWorker()
	w.stateMu.Unlock()
}

// Stop stops the writer and closes the file
func (w *Writer) Stop() {
	w.stateMu.Lock()
	if w.stopped {
		w.stateMu.Unlock()
		<-w.stopDone
		return
	}
	w.stopped = true
	close(w.writeQueue)
	w.stateMu.Unlock()

	// Wait for worker to finish
	logger.Info("Waiting for PCAP writer to finish")
	w.writerWg.Wait()

	// Close file
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	if w.file != nil && !w.fileClosed {
		if err := w.file.Close(); err != nil {
			logger.Error("Failed to close PCAP file during shutdown", "error", err)
		} else {
			logger.Info("PCAP file closed")
		}
		w.fileClosed = true
	}
	close(w.stopDone)
}

// QueuePackets queues packets for async writing
// Returns false if queue is full (non-blocking)
func (w *Writer) QueuePackets(packets []*data.CapturedPacket) bool {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	if !w.started || w.stopped {
		return false
	}
	linkKnown, linkType, exactLink := w.queuedLinkKnown, w.queuedLinkType, w.queuedExactLink
	for _, packet := range packets {
		ci, err := packetwire.PacketOutputCaptureInfo(packet)
		if err != nil {
			logger.Warn("PCAP queue rejected invalid capture record", "error", err)
			return false
		}
		if err := pcaputil.ValidateCaptureInfo(ci, packet.Data, constants.DefaultPCAPSnapLen); err != nil {
			if packet.OfflineProvenance != nil {
				logger.Warn("PCAP queue rejected invalid capture record", "error", err)
				return false
			}
			// Legacy invalid records retain asynchronous error reporting, but
			// cannot select a header that their worker write will never create.
			continue
		}
		actualLink := layers.LinkType(packet.LinkType)
		if packet.OfflineProvenance == nil && actualLink == 0 {
			actualLink = layers.LinkTypeEthernet
		}
		if linkKnown && actualLink != linkType && (exactLink || packet.OfflineProvenance != nil) {
			logger.Warn("PCAP queue rejected mixed link types", "file_link_type", linkType, "packet_link_type", actualLink)
			return false
		}
		if !linkKnown {
			linkKnown, linkType = true, actualLink
		}
		exactLink = exactLink || packet.OfflineProvenance != nil
	}
	select {
	case w.writeQueue <- writeRequest{packets: packets}:
		w.queuedLinkKnown, w.queuedLinkType, w.queuedExactLink = linkKnown, linkType, exactLink
		return true
	default:
		logger.Warn("PCAP write queue full, dropping batch", "packets", len(packets))
		return false
	}
}

// Flush places an ordered boundary behind already accepted writes, then syncs
// the same open file. Subsequent capture passes retain the writer and its queue.
func (w *Writer) Flush(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	result := make(chan error, 1)
	w.stateMu.Lock()
	if !w.started || w.stopped {
		w.stateMu.Unlock()
		return errors.New("PCAP writer is not active")
	}
	select {
	case w.writeQueue <- writeRequest{flushed: result}:
		w.stateMu.Unlock()
	case <-ctx.Done():
		w.stateMu.Unlock()
		return ctx.Err()
	}
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// QueueDepth returns the current queue depth
func (w *Writer) QueueDepth() int {
	return len(w.writeQueue)
}

// QueueCapacity returns the queue capacity
func (w *Writer) QueueCapacity() int {
	return cap(w.writeQueue)
}

// GetStats returns write error statistics
func (w *Writer) GetStats() (totalErrors, consecErrors uint64) {
	return w.writeErrors.Load(), w.consecErrors.Load()
}

// writeWorker processes PCAP write queue asynchronously (single writer)
func (w *Writer) writeWorker() {
	defer w.writerWg.Done()

	logger.Debug("PCAP write worker started")

	for request := range w.writeQueue {
		if request.flushed != nil {
			var result error
			if count := w.writeErrors.Load(); count != w.flushedErrors {
				result = fmt.Errorf("PCAP output had %d write errors before flush", count-w.flushedErrors)
				w.flushedErrors = count
			}
			if err := w.file.Sync(); err != nil {
				result = errors.Join(result, fmt.Errorf("sync PCAP output: %w", err))
			}
			request.flushed <- result
			continue
		}
		// Write batch to PCAP file (single writer - no mutex needed)
		w.writePacketBatch(request.packets)
	}
	logger.Debug("PCAP write queue drained and closed")
}

// writePacketBatch writes a batch of packets to PCAP file (called by single writer)
func (w *Writer) writePacketBatch(packets []*data.CapturedPacket) {
	// No mutex needed - single writer goroutine ensures serial access

	batchErrors := 0
	for _, pkt := range packets {
		ci, writeErr := packetwire.PacketOutputCaptureInfo(pkt)
		if writeErr == nil {
			writeErr = pcaputil.ValidateCaptureInfo(ci, pkt.Data, constants.DefaultPCAPSnapLen)
		}
		if writeErr == nil && !w.headerWritten {
			linkType := layers.LinkType(pkt.LinkType)
			if pkt.OfflineProvenance == nil && linkType == 0 {
				linkType = layers.LinkTypeEthernet
			}
			writeErr = w.writer.WriteFileHeader(constants.DefaultPCAPSnapLen, linkType)
			if writeErr == nil {
				w.headerWritten, w.fileLinkType = true, linkType
			}
		}
		if writeErr == nil && pkt.OfflineProvenance != nil && layers.LinkType(pkt.LinkType) != w.fileLinkType {
			writeErr = fmt.Errorf("PCAP packet link type differs from file header")
		}
		if writeErr == nil {
			writeErr = writeValidatedPacket(w.writer, ci, pkt.Data)
		}
		if err := writeErr; err != nil {
			batchErrors++
			w.writeErrors.Add(1)
			consecErrors := w.consecErrors.Add(1)

			// Log errors with rate limiting (max once per 10 seconds)
			now := time.Now().Unix()
			lastLogged := w.lastErrorLogged.Load()
			if now-lastLogged >= 10 {
				if w.lastErrorLogged.CompareAndSwap(lastLogged, now) {
					logger.Error("Failed to write packet to PCAP",
						"error", err,
						"consecutive_errors", consecErrors,
						"total_errors", w.writeErrors.Load())

					// Emit critical warning if many consecutive failures
					if consecErrors >= 100 {
						logger.Warn("PCAP writing may be failing due to disk full or permissions",
							"consecutive_errors", consecErrors,
							"recommendation", "check disk space and file permissions")
					}
				}
			}
		} else {
			// Successful write - reset consecutive error counter
			if w.consecErrors.Load() > 0 {
				w.consecErrors.Store(0)
			}
		}
	}

	// Log batch summary if there were errors
	if batchErrors > 0 && len(packets) > 0 {
		logger.Warn("PCAP batch write completed with errors",
			"batch_size", len(packets),
			"errors", batchErrors,
			"success_rate", float64(len(packets)-batchErrors)/float64(len(packets))*100)
	}
}

func writeValidatedPacket(writer *pcapgo.Writer, ci gopacket.CaptureInfo, data []byte) error {
	if err := pcaputil.ValidateCaptureInfo(ci, data, constants.DefaultPCAPSnapLen); err != nil {
		return err
	}
	return writer.WritePacket(ci, data)
}
