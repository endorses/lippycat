//go:build hunter || all

package buffer

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"google.golang.org/protobuf/proto"
)

// DiskOverflowBuffer provides disk-based buffering when memory queue is full
// Layout: [4-byte length][protobuf batch][4-byte length][protobuf batch]...
type DiskOverflowBuffer struct {
	// Configuration
	dir                  string // Directory for buffer files
	maxDiskBytes         uint64 // Maximum disk space to use
	selectionPool        *payloadbudget.Pool
	pinnedSelectionBytes uint64 // Protected by mu; disk-owned until record settlement.
	compressionLevel     int    // 0=none, 1-9=gzip level

	// State
	mu            sync.Mutex
	currentSize   atomic.Uint64 // Current total bytes on disk
	writeSequence uint64        // Monotonic write counter
	readSequence  uint64        // Monotonic read counter (for cleanup)

	closed     bool
	closeErr   error
	writeFault error
	admitted   map[uint64]admittedRecord
	accounted  map[uint64]bool                    // Files already settled, including failed writes.
	openWriter func(string) (bufferWriter, error) // Instance-local file owner boundary.

	// The batch counters and their overflow marker are protected by mu.
	counterEpoch      string
	countersSaturated bool
	totalWrites       uint64        // Total batches written to disk
	totalReads        uint64        // Total batches read from disk
	totalDropped      uint64        // Total batches dropped (disk full)
	peakDiskBytes     atomic.Uint64 // Peak disk usage
}

// Settlement counts custody discarded by an operation, never a transferred batch.
// UnknownRecords have no admitted packet count and must not be converted to packets.
type Settlement struct {
	PacketProducts uint64
	UnknownRecords uint64
}

// bufferWriter is the write-side file contract. Reads and cleanup retain their
// filesystem ownership; tests can exercise partial writes at this exact boundary.
type bufferWriter interface {
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

// ErrDiskWrite identifies terminal overflow file creation, write or close
// errors. Refusals before opening the file retain their own causes.
var ErrDiskWrite = errors.New("disk overflow write failed")

// ErrDiskCapacity indicates that the configured overflow byte limit refused the batch.
var ErrDiskCapacity = errors.New("disk buffer full")

func openBufferWriter(filename string) (bufferWriter, error) {
	return os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
}

type admittedRecord struct {
	packets, bytes   uint64
	selectionVersion uint8
	payloadHash      [32]byte
	selection        *selectionSidecar
}

func saturatedAdd(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

// Config contains disk buffer configuration
type Config struct {
	ForwardingPayloadPool *payloadbudget.Pool
	Dir                   string // Directory for buffer files (default: /var/tmp/lippycat-buffer)
	MaxDiskBytes          uint64 // Maximum disk space (default: 1GB)
	CompressionLevel      int    // Compression level 0-9 (default: 0 = disabled for speed)
}

// New creates a new disk overflow buffer
func New(config Config) (*DiskOverflowBuffer, error) {
	// Set defaults
	if config.Dir == "" {
		config.Dir = "/var/tmp/lippycat-buffer"
	}
	if config.MaxDiskBytes == 0 {
		config.MaxDiskBytes = 1024 * 1024 * 1024 // 1GB default
	}

	// Create directory if it doesn't exist
	if err := os.MkdirAll(config.Dir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create buffer directory: %w", err)
	}

	// Clean up any existing buffer files from previous runs
	pattern := filepath.Join(config.Dir, "batch-*.pb")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, fmt.Errorf("find stale buffer files: %w", err)
	}
	// Check the complete old file set before removing any record. An older
	// profile must never erase evidence it cannot faithfully replay.
	for _, match := range matches {
		if err := rejectStoredOfflineProvenance(match); err != nil {
			return nil, err
		}
	}
	for _, match := range matches {
		if err := os.Remove(match); err != nil {
			return nil, fmt.Errorf("remove stale buffer file %s: %w", match, err)
		}
	}

	return &DiskOverflowBuffer{
		dir:              config.Dir,
		selectionPool:    config.ForwardingPayloadPool,
		maxDiskBytes:     config.MaxDiskBytes,
		compressionLevel: config.CompressionLevel,
		admitted:         make(map[uint64]admittedRecord),
		accounted:        make(map[uint64]bool),
		openWriter:       openBufferWriter,
		counterEpoch:     rand.Text(),
	}, nil
}

// Write admits one complete batch. Failed writes never enter the custody ledger.
func (b *DiskOverflowBuffer) Write(batch *data.PacketBatch) error {
	return b.WriteWithSelection(batch, nil)
}

// WriteWithSelection binds local-only evidence to the exact stored protobuf.
// This sidecar exists only for this buffer owner; startup discards old files.
func (b *DiskOverflowBuffer) WriteWithSelection(batch *data.PacketBatch, selection []*pipeline.LocalSelectionProof) error {
	return b.write(batch, selection, nil)
}

// WriteForwardingBatch transfers the admitted packet proofs and their existing
// credits only after the wire record is committed. A failed write leaves the
// caller owning every packet and its forwarding reservation.
func (b *DiskOverflowBuffer) WriteForwardingBatch(batch *data.PacketBatch, packets []*pipeline.PacketEnvelope) error {
	if batch == nil || len(packets) != len(batch.Packets) {
		return errors.New("forwarding packet count differs from overflow batch")
	}
	return b.write(batch, nil, packets)
}

func (b *DiskOverflowBuffer) write(batch *data.PacketBatch, selection []*pipeline.LocalSelectionProof, packets []*pipeline.PacketEnvelope) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return fmt.Errorf("disk buffer closed")
	}
	if b.writeFault != nil {
		return fmt.Errorf("disk buffer write fault: %w", b.writeFault)
	}
	if batch == nil {
		return fmt.Errorf("nil disk buffer batch")
	}
	if err := packetwire.RejectOfflineProvenanceBatch(batch); err != nil {
		return err
	}
	if selection != nil && len(selection) != len(batch.Packets) {
		return fmt.Errorf("local selection count differs from packet count")
	}
	if size := proto.Size(batch); size > 10*1024*1024 || uint64(size) > math.MaxUint32 {
		return fmt.Errorf("batch too large")
	}
	pbData, err := proto.Marshal(batch)
	if err != nil {
		return fmt.Errorf("serialize batch: %w", err)
	}
	if len(pbData) > 10*1024*1024 || uint64(len(pbData)) > math.MaxUint32 {
		return fmt.Errorf("batch too large")
	}
	needed := uint64(4) + uint64(len(pbData))
	current := b.currentSize.Load()
	if current > b.maxDiskBytes || needed > b.maxDiskBytes-current {
		b.incrementBatchCounter(&b.totalDropped)
		return ErrDiskCapacity
	}
	// Only this disk owner can carry the group across an overflow write.
	// Roll back any references acquired before a later refusal or write error.
	var sidecar *selectionSidecar
	if packets != nil {
		sidecar, err = stageForwardingSelection(packets, b.selectionPool)
	} else {
		sidecar, err = retainDiskSelection(selection, b.selectionPool)
	}
	if err != nil {
		return err
	}
	defer func() { sidecar.release() }()
	sequence := b.writeSequence
	// O_EXCL prevents appending to a previous partial or unknown file.
	filename := b.filename(sequence)
	f, err := b.openWriter(filename)
	if err != nil {
		return fmt.Errorf("%w: create buffer file: %w", ErrDiskWrite, err)
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(pbData)))
	written, writeErr := f.Write(prefix[:])
	if writeErr == nil && written != len(prefix) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		written, writeErr = f.Write(pbData)
		if writeErr == nil && written != len(pbData) {
			writeErr = io.ErrShortWrite
		}
	}
	if writeErr == nil {
		if err := f.Sync(); err != nil {
			logger.Warn("Failed to sync buffer file", "error", err)
		}
	}
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		removeErr := os.Remove(filename)
		if removeErr != nil {
			b.accounted[sequence] = true
			b.writeFault = removeErr
			b.writeSequence++
			// The failed, unadmitted file still occupies disk space. Reject later
			// admissions and keep a conservative charge until owner finalization.
			retained := needed
			if info, statErr := os.Stat(filename); statErr == nil {
				retained = uint64(info.Size())
			}
			b.currentSize.Store(saturatedAdd(current, retained))
		}
		return fmt.Errorf("%w: write buffer file: %w", ErrDiskWrite, errors.Join(err, removeErr))
	}
	b.writeSequence++
	sidecar.commitForwardingSelection(packets)
	b.admitted[sequence] = admittedRecord{packets: uint64(len(batch.Packets)), bytes: needed, selectionVersion: 1, payloadHash: sha256.Sum256(pbData), selection: sidecar}
	if sidecar != nil {
		b.pinnedSelectionBytes += sidecar.bytes
	}
	sidecar = nil // The admitted record owns the credits and group references.
	newSize := b.currentSize.Add(needed)
	b.incrementBatchCounter(&b.totalWrites)
	if newSize > b.peakDiskBytes.Load() {
		b.peakDiskBytes.Store(newSize)
	}
	return nil
}

func (b *DiskOverflowBuffer) filename(sequence uint64) string {
	return filepath.Join(b.dir, fmt.Sprintf("batch-%010d.pb", sequence))
}

// Read retains compatibility; callers accounting custody should use ReadWithOutcome.
func (b *DiskOverflowBuffer) Read() (*data.PacketBatch, error) {
	batch, _, err := b.ReadWithOutcome()
	return batch, err
}

// ReadWithOutcome transfers one batch or settles one unreadable record. It never
// recursively locks, and failed removals cannot cause a record to be counted twice.
func (b *DiskOverflowBuffer) ReadWithOutcome() (*data.PacketBatch, Settlement, error) {
	return b.readWithOutcome(nil, nil, nil)
}

// ReadWithSelection transfers hash-bound owner-local evidence separately from
// transport claims. The caller must release each returned MultipartSMS reference.
func (b *DiskOverflowBuffer) ReadWithSelection() (*data.PacketBatch, []*pipeline.LocalSelectionProof, Settlement, error) {
	return b.ReadWithDecodedAdmission(nil, nil)
}

// ErrReadAdmissionDeferred leaves disk custody untouched. Callers may retry
// after their queue payload allowance has space.
var ErrReadAdmissionDeferred = errors.New("disk read admission deferred")

func (b *DiskOverflowBuffer) ReadWithSelectionAdmission(admit func(uint64) error) (*data.PacketBatch, []*pipeline.LocalSelectionProof, Settlement, error) {
	return b.ReadWithDecodedAdmission(admit, nil)
}

// ReadWithDecodedAdmission admits the wire prefix before allocating its bounded
// input, then the native batch before removing the verified disk record.
func (b *DiskOverflowBuffer) ReadWithDecodedAdmission(admit func(uint64) error, admitDecoded func(*data.PacketBatch) error) (*data.PacketBatch, []*pipeline.LocalSelectionProof, Settlement, error) {
	var selection *selectionSidecar
	var prefix func(uint64, uint64) error
	if admit != nil {
		prefix = func(length, _ uint64) error { return admit(length) }
	}
	batch, settled, err := b.readWithOutcome(&selection, prefix, func(wire *data.PacketBatch, _ *selectionSidecar) error {
		if admitDecoded != nil {
			return admitDecoded(wire)
		}
		return nil
	})
	return batch, selection.takeProofs(), settled, err
}

// ReadForForwarding transfers sidecar custody only after hash verification,
// native admission and successful removal of the on-disk record.
func (b *DiskOverflowBuffer) ReadForForwarding(admit func(length, pinned uint64) error, decode func(*data.PacketBatch, func(int) *pipeline.LocalSelectionProof) (*pipeline.PacketBatch, error)) (*pipeline.PacketBatch, Settlement, error) {
	var selection *selectionSidecar
	var batch *pipeline.PacketBatch
	_, settled, err := b.readWithOutcome(&selection, admit, func(wire *data.PacketBatch, sidecar *selectionSidecar) error {
		var err error
		batch, err = decode(wire, sidecar.proofAt)
		if err == nil && (batch == nil || len(batch.Packets) != len(wire.Packets)) {
			return errors.New("decoded overflow batch packet count differs from stored batch")
		}
		return err
	})
	if err != nil {
		// Native admission can succeed before the subsequent disk unlink fails.
		batch.ReleaseForwardingPayload()
		return nil, settled, err
	}
	selection.transferTo(batch)
	return batch, settled, nil
}

func (b *DiskOverflowBuffer) readWithOutcome(selection **selectionSidecar, admit func(uint64, uint64) error, admitDecoded func(*data.PacketBatch, *selectionSidecar) error) (*data.PacketBatch, Settlement, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, Settlement{}, nil
	}
	sequence := b.readSequence
	var record admittedRecord
	var known bool
	var filename string
	var f *os.File
	var err error
	for {
		record, known = b.admitted[sequence]
		filename = b.filename(sequence)
		if b.accounted[sequence] && sequence < b.writeSequence {
			sequence++
			continue
		}
		f, err = os.Open(filename)
		if os.IsNotExist(err) && !known {
			if sequence < b.writeSequence {
				sequence++
				continue
			}
			b.readSequence = sequence
			return nil, Settlement{}, nil
		}
		break
	}
	var batch data.PacketBatch
	if err == nil {
		var prefix [4]byte
		_, err = io.ReadFull(f, prefix[:])
		if err == nil {
			length := binary.BigEndian.Uint32(prefix[:])
			if length > 10*1024*1024 {
				err = fmt.Errorf("invalid batch length: %d", length)
			} else {
				// Inspect field headers before even terminal credit refusal can
				// retire a profile this owner cannot faithfully represent.
				err = packetwire.RejectOfflineProvenanceBatchReader(f, int64(length))
				if err == nil {
					_, err = f.Seek(4, io.SeekStart)
				}
				if err == nil && admit != nil {
					if admissionErr := admit(uint64(length), b.pinnedSelectionBytes); admissionErr != nil {
						if errors.Is(admissionErr, ErrReadAdmissionDeferred) {
							closeErr := f.Close()
							if closeErr != nil {
								logger.Error("Close deferred disk replay input", "file", filename, "error", closeErr)
							}
							return nil, Settlement{}, errors.Join(admissionErr, closeErr)
						}
						err = admissionErr
					}
				}
				if err == nil {
					payload := make([]byte, length)
					_, err = io.ReadFull(f, payload)
					if err == nil {
						err = packetwire.RejectOfflineProvenanceBatchWire(payload)
					}
					if err == nil && known && record.selectionVersion != 0 && (record.selectionVersion != 1 || sha256.Sum256(payload) != record.payloadHash) {
						err = fmt.Errorf("local admission evidence does not match stored batch")
					}
					if err == nil {
						err = signedwire.Validate(payload, batch.ProtoReflect().Descriptor())
					}
					if err == nil {
						err = proto.Unmarshal(payload, &batch)
					}
					if err == nil {
						var trailing [1]byte
						n, endErr := f.Read(trailing[:])
						if n != 0 || endErr != io.EOF {
							err = fmt.Errorf("unexpected trailing buffer data (bytes=%d, error=%v)", n, endErr)
						}
					}
				}
			}
		}
		err = errors.Join(err, f.Close())
	}
	if errors.Is(err, packetwire.ErrOfflineProvenanceUnsupported) {
		return nil, Settlement{}, fmt.Errorf("unsupported overflow record profile: %w", err)
	}
	if err == nil && !known {
		err = fmt.Errorf("buffer record was not admitted by this owner")
	}
	if err == nil && known && uint64(len(batch.Packets)) != record.packets {
		err = fmt.Errorf("admitted packet count changed: expected %d, got %d", record.packets, len(batch.Packets))
	}
	if err == nil && selection == nil && record.selection != nil {
		for _, item := range record.selection.entries {
			if item.proof != nil && item.proof.MultipartSMS != nil {
				err = errors.New("multipart SMS overflow replay requires a selection owner")
				break
			}
		}
	}
	// The decoded record is still in disk custody. A transient refusal while
	// pricing its native representation leaves the same record retryable.
	if err == nil && admitDecoded != nil {
		err = admitDecoded(&batch, record.selection)
		if errors.Is(err, ErrReadAdmissionDeferred) {
			return nil, Settlement{}, err
		}
	}
	removeErr := os.Remove(filename)
	if os.IsNotExist(removeErr) {
		removeErr = nil
	}
	err = errors.Join(err, removeErr)
	delete(b.admitted, sequence)
	if record.selection != nil {
		b.pinnedSelectionBytes -= record.selection.bytes
	}
	defer func() { record.selection.release() }()
	if removeErr != nil {
		b.accounted[sequence] = true
		b.writeFault = errors.Join(b.writeFault, removeErr)
	}
	b.readSequence = sequence + 1
	if b.readSequence > b.writeSequence {
		b.writeSequence = b.readSequence
	}
	if known && removeErr == nil {
		current := b.currentSize.Load()
		if record.bytes >= current {
			b.currentSize.Store(0)
		} else {
			b.currentSize.Store(current - record.bytes)
		}
	}
	if err != nil {
		settlement := Settlement{UnknownRecords: 1}
		if known {
			settlement = Settlement{PacketProducts: record.packets}
		}
		return nil, settlement, fmt.Errorf("read buffer file %s: %w", filename, err)
	}
	b.incrementBatchCounter(&b.totalReads)
	if selection != nil && record.selectionVersion == 1 {
		*selection = record.selection
		record.selection = nil
	}
	return &batch, Settlement{}, nil
}

// Close retains compatibility; use CloseWithOutcome to account abandoned custody.
func (b *DiskOverflowBuffer) Close() error { _, err := b.CloseWithOutcome(); return err }

// CloseWithOutcome finalizes ownership even when filesystem cleanup fails.
// Subsequent calls report no new settlement and retain the cleanup error.
func (b *DiskOverflowBuffer) CloseWithOutcome() (Settlement, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return Settlement{}, b.closeErr
	}
	matches, err := filepath.Glob(filepath.Join(b.dir, "batch-*.pb"))
	if err != nil {
		return Settlement{}, err
	}
	for _, filename := range matches {
		if err := rejectStoredOfflineProvenance(filename); err != nil {
			return Settlement{}, err
		}
	}
	b.closed = true
	var settlement Settlement
	knownFiles := make(map[string]bool, len(b.admitted)+len(b.accounted))
	for sequence, record := range b.admitted {
		record.selection.release()
		settlement.PacketProducts = saturatedAdd(settlement.PacketProducts, record.packets)
		knownFiles[b.filename(sequence)] = true
	}
	for sequence := range b.accounted {
		knownFiles[b.filename(sequence)] = true
	}
	b.closeErr = nil
	for _, filename := range matches {
		if !knownFiles[filename] {
			settlement.UnknownRecords = saturatedAdd(settlement.UnknownRecords, 1)
		}
		if err := os.Remove(filename); err != nil {
			b.closeErr = errors.Join(b.closeErr, fmt.Errorf("remove buffer file %s: %w", filename, err))
		}
	}
	clear(b.admitted)
	b.pinnedSelectionBytes = 0
	clear(b.accounted)
	b.currentSize.Store(0)
	return settlement, b.closeErr
}

// incrementBatchCounter runs under the same lock as the recorded disk operation.
func (b *DiskOverflowBuffer) incrementBatchCounter(count *uint64) {
	next, overflow := counterutil.Sum(*count, 1)
	*count = next
	b.countersSaturated = b.countersSaturated || overflow
}

// GetMetrics returns admitted custody gauges and lifetime batch counters.
func (b *DiskOverflowBuffer) GetMetrics() DiskBufferMetrics {
	b.mu.Lock()
	defer b.mu.Unlock()
	return DiskBufferMetrics{
		CounterEpoch: b.counterEpoch, CountersSaturated: b.countersSaturated,
		CurrentBytes: b.currentSize.Load(), MaxBytes: b.maxDiskBytes,
		TotalWrites: b.totalWrites, TotalReads: b.totalReads,
		TotalDropped: b.totalDropped, PeakBytes: b.peakDiskBytes.Load(),
		PendingBatches: uint64(len(b.admitted)),
	}
}

// DiskBufferMetrics contains disk buffer statistics
type DiskBufferMetrics struct {
	CounterEpoch      string // Identifies the buffer that owns TotalWrites, TotalReads and TotalDropped
	CountersSaturated bool   // A batch counter exceeded its representable maximum during this epoch
	CurrentBytes      uint64 // Current bytes on disk
	MaxBytes          uint64 // Maximum allowed bytes
	TotalWrites       uint64 // Total batches written
	TotalReads        uint64 // Total batches read
	TotalDropped      uint64 // Total batches dropped (disk full)
	PeakBytes         uint64 // Peak disk usage
	PendingBatches    uint64 // Number of batches waiting to be read
}

// Utilization returns disk buffer utilization as a percentage (0.0 to 1.0)
func (m DiskBufferMetrics) Utilization() float64 {
	if m.MaxBytes == 0 {
		return 0.0
	}
	return float64(m.CurrentBytes) / float64(m.MaxBytes)
}

// rejectStoredOfflineProvenance recognizes unsupported packet sidecars without
// decoding nested objects. Legacy malformed stale files retain their existing
// cleanup policy; readable framed sidecars must instead survive inspection.
func rejectStoredOfflineProvenance(filename string) (result error) {
	file, err := os.Open(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect overflow profile: %w", err)
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	var prefix [4]byte
	if _, err := io.ReadFull(file, prefix[:]); err != nil {
		return nil
	}
	size := binary.BigEndian.Uint32(prefix[:])
	if size > 10*1024*1024 {
		return nil
	}
	if err := packetwire.RejectOfflineProvenanceBatchReader(file, int64(size)); errors.Is(err, packetwire.ErrOfflineProvenanceUnsupported) {
		return fmt.Errorf("unsupported stored overflow profile: %w", err)
	}
	return nil
}
