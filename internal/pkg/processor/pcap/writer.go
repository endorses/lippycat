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
	"github.com/endorses/lippycat/internal/pkg/packetview"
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
	groups  []*packetview.FragmentOriginals
	written chan error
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
	return w.queue(nil, writeRequest{packets: packets}) == nil
}

// WriteFragmentBatch submits a mixed native batch in its original logical order.
// A nonnil group replaces its datagram in this sink only. The caller retains
// the payload lease until the worker acknowledges the write, even on shutdown.
func (w *Writer) WriteFragmentBatch(ctx context.Context, packets []*data.CapturedPacket, groups []*packetview.FragmentOriginals) error {
	if len(groups) != len(packets) {
		return errors.New("PCAP fragment batch does not align with packet selection")
	}
	for _, group := range groups {
		if group != nil {
			if err := pcaputil.ValidateFragmentOriginals(group); err != nil {
				return err
			}
		}
	}
	done := make(chan error, 1)
	if err := w.queue(ctx, writeRequest{packets: packets, groups: groups, written: done}); err != nil {
		return err
	}
	return <-done
}

type outputRecord struct {
	raw   []byte
	link  layers.LinkType
	ci    gopacket.CaptureInfo
	exact bool
	err   error
}

func (r writeRequest) records(yield func(outputRecord) bool) {
	for index, packet := range r.packets {
		if r.groups != nil && r.groups[index] != nil {
			group := r.groups[index]
			for i := 0; i < group.Len(); i++ {
				raw, link, ci, _, _ := group.Record(i)
				if !yield(outputRecord{raw: raw, link: link, ci: ci, exact: true}) {
					return
				}
			}
			continue
		}
		ci, err := packetwire.PacketOutputCaptureInfo(packet)
		record := outputRecord{ci: ci, err: err}
		if packet != nil {
			record.raw, record.link = packet.Data, layers.LinkType(packet.LinkType)
			record.exact = packet.OfflineProvenance != nil
			if !record.exact && record.link == 0 {
				record.link = layers.LinkTypeEthernet
			}
		}
		if !yield(record) {
			return
		}
	}
}

func (w *Writer) queue(ctx context.Context, request writeRequest) error {
	w.stateMu.Lock()
	defer w.stateMu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if !w.started || w.stopped {
		return errors.New("PCAP writer is not active")
	}
	linkKnown, linkType, exactLink := w.queuedLinkKnown, w.queuedLinkType, w.queuedExactLink
	for record := range request.records {
		if record.err != nil {
			logger.Warn("PCAP queue rejected invalid capture record", "error", record.err)
			return record.err
		}
		if err := pcaputil.ValidateCaptureInfo(record.ci, record.raw, constants.DefaultPCAPSnapLen); err != nil {
			if record.exact || request.written != nil {
				logger.Warn("PCAP queue rejected invalid capture record", "error", err)
				return err
			}
			// Invalid legacy records report errors asynchronously without selecting the header.
			continue
		}
		if linkKnown && record.link != linkType && (exactLink || record.exact || request.written != nil) {
			logger.Warn("PCAP queue rejected mixed link types", "file_link_type", linkType, "packet_link_type", record.link)
			return errors.New("PCAP packet link type differs from file header")
		}
		if !linkKnown {
			linkKnown, linkType = true, record.link
		}
		exactLink = exactLink || record.exact
	}
	if ctx != nil {
		select {
		case w.writeQueue <- request:
		case <-ctx.Done():
			return ctx.Err()
		}
	} else {
		select {
		case w.writeQueue <- request:
		default:
			logger.Warn("PCAP write queue full, dropping batch", "packets", len(request.packets))
			return errors.New("PCAP write queue is full")
		}
	}
	w.queuedLinkKnown, w.queuedLinkType, w.queuedExactLink = linkKnown, linkType, exactLink
	return nil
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
		err := w.writePacketBatch(request)
		if request.written != nil {
			request.written <- err
		}
	}
	logger.Debug("PCAP write queue drained and closed")
}

// writePacketBatch writes a batch of packets to PCAP file (called by single writer)
func (w *Writer) writePacketBatch(request writeRequest) error {
	var firstError error
	var batchErrors, recordCount int
	for record := range request.records {
		recordCount++
		writeErr := record.err
		if writeErr == nil {
			writeErr = pcaputil.ValidateCaptureInfo(record.ci, record.raw, constants.DefaultPCAPSnapLen)
		}
		if writeErr == nil && !w.headerWritten {
			writeErr = w.writer.WriteFileHeader(constants.DefaultPCAPSnapLen, record.link)
			if writeErr == nil {
				w.headerWritten, w.fileLinkType = true, record.link
			}
		}
		if writeErr == nil && record.exact && record.link != w.fileLinkType {
			writeErr = fmt.Errorf("PCAP packet link type differs from file header")
		}
		if writeErr == nil {
			writeErr = w.writer.WritePacket(record.ci, record.raw)
		}
		if err := writeErr; err != nil {
			if firstError == nil {
				firstError = err
			}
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
			if request.written != nil {
				// Grouped replay is acknowledged. Do not write a later member
				// or following datagram after an incomplete file record.
				break
			}
		} else {
			// Successful write - reset consecutive error counter
			if w.consecErrors.Load() > 0 {
				w.consecErrors.Store(0)
			}
		}
	}

	// Log batch summary if there were errors
	if batchErrors > 0 {
		logger.Warn("PCAP batch write completed with errors",
			"batch_size", recordCount,
			"errors", batchErrors,
			"success_rate", float64(recordCount-batchErrors)/float64(recordCount)*100)
	}
	return firstError
}
