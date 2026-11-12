package capture

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/google/gopacket/pcapgo"
)

const (
	DefaultOfflineMaxPacketBytes uint64 = 1 << 20
	DefaultOfflineMaxRecordBytes uint64 = 16 << 20
	DefaultOfflineMaxReaderBytes uint64 = 64 << 20
	DefaultOfflineMaxTempBytes   uint64 = 1 << 30
	DefaultOfflineMaxFiles       uint32 = 1024
	DefaultOfflineMaxInterfaces  uint32 = 4096
)

// OfflineReaderLimits bounds physical reader buffering, independently of capture
// queues, fragment retention and downstream protocol analysis. Nil typed options
// preserve the existing shared reader's legacy limits.
type OfflineReaderLimits struct {
	MaxPacketBytes, MaxRecordBytes, MaxReaderBytes, MaxTempBytes uint64
	MaxFiles, MaxInterfaces                                      uint32
}

func DefaultOfflineReaderLimits() OfflineReaderLimits {
	return OfflineReaderLimits{DefaultOfflineMaxPacketBytes, DefaultOfflineMaxRecordBytes, DefaultOfflineMaxReaderBytes, DefaultOfflineMaxTempBytes, DefaultOfflineMaxFiles, DefaultOfflineMaxInterfaces}
}

func (l OfflineReaderLimits) Resolve() (OfflineReaderLimits, error) {
	if l.MaxPacketBytes == 0 || l.MaxRecordBytes == 0 || l.MaxReaderBytes == 0 || l.MaxTempBytes == 0 || l.MaxFiles == 0 || l.MaxInterfaces == 0 {
		return l, errors.New("offline reader limits must be positive")
	}
	maxInt := uint64(^uint(0) >> 1)
	if l.MaxPacketBytes > math.MaxUint32 || l.MaxRecordBytes > math.MaxUint32 || l.MaxReaderBytes > maxInt || l.MaxTempBytes > math.MaxInt64 || uint64(l.MaxFiles) > maxInt || uint64(l.MaxInterfaces) > maxInt {
		return l, errors.New("offline reader limits exceed native or capture format representation")
	}
	if l.MaxPacketBytes > math.MaxUint64-16 || l.MaxPacketBytes+16 > l.MaxRecordBytes || l.MaxRecordBytes > l.MaxReaderBytes {
		return l, errors.New("offline limits require max_packet_bytes + 16 <= max_record_bytes <= max_reader_bytes")
	}
	baseline, err := l.workspaceBytes()
	if err != nil {
		return l, err
	}
	if baseline > l.MaxReaderBytes {
		return l, fmt.Errorf("offline max_reader_bytes cannot fit reader workspace (%d bytes)", baseline)
	}
	return l, nil
}

// workspaceBytes reserves simultaneous old/new physical blocks and packets,
// two uint16-length option buffers, three nested 4KiB bufio buffers, and the
// existing backing reader's conservative 256KiB inflater allowance. Exact fixed
// interface tables avoid append growth. Retained option strings are separate.
func (l OfflineReaderLimits) workspaceBytes() (uint64, error) {
	n := uint64(256<<10) + 3*4096 + 2*math.MaxUint16
	for _, v := range []uint64{l.MaxRecordBytes, l.MaxRecordBytes, l.MaxPacketBytes, l.MaxPacketBytes,
		uint64(unsafe.Sizeof(offlineCursor{})), uint64(unsafe.Sizeof(checkedNGReader{})), uint64(unsafe.Sizeof(pcapgo.NgReader{})), uint64(unsafe.Sizeof(offlinePCAPReader{})), 3 * uint64(unsafe.Sizeof(bufio.Reader{})), uint64(unsafe.Sizeof(gzip.Reader{})), 2*uint64(unsafe.Sizeof(offlineReaderReservation{})) + 2*offline.TransientReservationMetadataBytes()} {
		if v > math.MaxUint64-n {
			return 0, errors.New("offline reader workspace overflow")
		}
		n += v
	}
	descriptor := uint64(unsafe.Sizeof(offlineNGInterface{})) + uint64(unsafe.Sizeof(pcapgo.NgInterface{}))
	if uint64(l.MaxInterfaces) > (math.MaxUint64-n)/descriptor {
		return 0, errors.New("offline interface table allocation overflow")
	}
	n += uint64(l.MaxInterfaces) * descriptor
	if n > uint64(^uint(0)>>1) {
		return 0, errors.New("offline reader workspace exceeds native allocation representation")
	}
	return n, nil
}

func OfflineSourceArgumentLimit(limits *OfflineReaderLimits) (uint32, error) {
	if limits == nil {
		return MaxOfflineSources, nil
	}
	l, err := limits.Resolve()
	if err != nil {
		return 0, err
	}
	return l.MaxFiles, nil
}

type offlineReaderBudgetKey struct{}
type offlineReaderStorageKey struct{}
type offlineReaderBudget struct {
	mu     sync.Mutex
	limits OfflineReaderLimits
	used   uint64
}

func WithOfflineReaderLimits(ctx context.Context, limits OfflineReaderLimits) (context.Context, error) {
	l, err := limits.Resolve()
	if err != nil {
		return nil, err
	}
	if b := offlineReaderBudgetFromContext(ctx); b != nil {
		if b.limits != l {
			return nil, errors.New("cannot replace shared offline reader limits")
		}
		return ctx, nil
	}
	if interfaces, ok := ctx.Value(offlineInterfaceBudgetKey{}).(*offlineInterfaceBudget); ok {
		interfaces.mu.Lock()
		if interfaces.limit == 0 {
			interfaces.limit = maxOfflineNGInterfaces
		}
		interfaces.limit = min(interfaces.limit, l.MaxInterfaces)
		interfaces.mu.Unlock()
	} else {
		ctx = context.WithValue(ctx, offlineInterfaceBudgetKey{}, &offlineInterfaceBudget{limit: l.MaxInterfaces})
	}
	return context.WithValue(ctx, offlineReaderBudgetKey{}, &offlineReaderBudget{limits: l}), nil
}
func offlineReaderBudgetFromContext(ctx context.Context) *offlineReaderBudget {
	b, _ := ctx.Value(offlineReaderBudgetKey{}).(*offlineReaderBudget)
	return b
}
func withOfflineReaderOptions(ctx context.Context, options CaptureOptions) (context.Context, error) {
	if options.OfflineReaderLimits == nil {
		return ctx, nil
	}
	return WithOfflineReaderLimits(ctx, *options.OfflineReaderLimits)
}
func offlineFileLimitFromContext(ctx context.Context) uint32 {
	if b := offlineReaderBudgetFromContext(ctx); b != nil {
		return b.limits.MaxFiles
	}
	return MaxOfflineSources
}

type offlineReaderReservation struct {
	once    sync.Once
	budget  *offlineReaderBudget
	bytes   uint64
	storage io.Closer
}

func (r *offlineReaderReservation) Close() error {
	if r == nil {
		return nil
	}
	var err error
	r.once.Do(func() {
		if r.storage != nil {
			err = r.storage.Close()
		}
		r.budget.mu.Lock()
		r.budget.used -= r.bytes
		r.budget.mu.Unlock()
	})
	return err
}
func reserveOfflineReader(ctx context.Context, n uint64) (*offlineReaderReservation, error) {
	b := offlineReaderBudgetFromContext(ctx)
	if b == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b.mu.Lock()
	if n > b.limits.MaxReaderBytes-b.used {
		b.mu.Unlock()
		return nil, errors.New("offline aggregate reader buffering limit exceeded")
	}
	b.used += n
	b.mu.Unlock()
	r := &offlineReaderReservation{budget: b, bytes: n}
	if storage, _ := ctx.Value(offlineReaderStorageKey{}).(*offline.Storage); storage != nil {
		claim, err := storage.ReserveTransient(ctx, n)
		if err != nil {
			return nil, errors.Join(err, r.Close())
		}
		r.storage = claim
	} else if cfg, ok := ctx.Value(offlineBackingsKey{}).(offlineBackingsConfig); ok && cfg.registry != nil {
		if cfg.registry.DiskLimit() > b.limits.MaxTempBytes {
			return nil, errors.Join(errors.New("offline storage disk allowance exceeds configured reader max_temp_bytes"), r.Close())
		}
		claim, err := cfg.registry.ReserveTransient(ctx, n)
		if err != nil {
			return nil, errors.Join(err, r.Close())
		}
		r.storage = claim
	}
	return r, nil
}

// Indexed readers borrow the same Storage memory/disk ledger as every dataset
// and scratch owner. Direct finite streaming creates no temporary disk state.
func withOfflineReaderStorage(ctx context.Context, s *offline.Storage) (context.Context, error) {
	if b := offlineReaderBudgetFromContext(ctx); b != nil && s.DiskLimit() > b.limits.MaxTempBytes {
		return nil, errors.New("offline storage disk allowance exceeds configured reader max_temp_bytes")
	}
	return context.WithValue(ctx, offlineReaderStorageKey{}, s), nil
}
