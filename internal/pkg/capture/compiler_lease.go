package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// ErrCaptureCompilerExpired identifies a compiler whose capture generation ended
// or whose owner explicitly revoked its compilation capability.
var ErrCaptureCompilerExpired = errors.New("capture compiler generation is no longer available")

// ErrKernelPolicyInstallerConflict means a second socket filter owner cannot
// preserve the exact capture predicate over the represented Ethernet frame.
var ErrKernelPolicyInstallerConflict = errors.New("the socket admission backend cannot enforce a separate live capture filter")

// CompiledCaptureSourceFilter is detached from its capture handle. Instructions
// are compiled for this exact source's actual framing, snaplen and device context.
type CompiledCaptureSourceFilter struct {
	SourceIndex  uint32
	SourceName   string
	LinkType     layers.LinkType
	Snaplen      int
	Instructions []pcap.BPFInstruction
}

// CompiledCaptureFilters belongs to one uninterrupted capture generation. The
// generation ID is an opaque compiler identity, not capture authorization.
type CompiledCaptureFilters struct {
	GenerationID string
	Sources      []CompiledCaptureSourceFilter
}

type captureCompilerSource struct {
	installer     FilterInstaller
	index         uint32
	name          string
	link          layers.LinkType
	snaplen       int
	handle        *pcap.Handle
	canOpenKernel bool
	offline       bool
	closed        *atomic.Bool
	joined        *atomic.Bool
	joinedDone    <-chan struct{}
}

// CaptureCompilerLease permits compilation on existing capture handles without
// exposing them or changing their installed filters. Capture owns those handles;
// closing this lease only revokes compilation. Generation shutdown also revokes
// it. Native compilation cannot be interrupted; context cancellation is checked
// before and after each source operation. A compiler may wait for an in-progress
// live handle read to finish using that source's existing read timeout. Explicit
// offline sources compile independently from their confirmed DLT and snaplen,
// without touching a cursor that may be waiting for a pipe record.
type CaptureCompilerLease struct {
	ctx        context.Context
	generation string
	sources    []captureCompilerSource
	closed     atomic.Bool
}

func newCaptureCompilerLease(ctx context.Context, generation string, sources []captureCompilerSource) *CaptureCompilerLease {
	owned := append([]captureCompilerSource(nil), sources...)
	sort.Slice(owned, func(i, j int) bool { return owned[i].index < owned[j].index })
	return &CaptureCompilerLease{ctx: ctx, generation: generation, sources: owned}
}

// GenerationID returns the stable opaque identity of this compiler generation.
func (l *CaptureCompilerLease) GenerationID() string { return l.generation }

// AllSourcesJoined reports that every source has retired its native handle and
// attachment resources. Revoking a compiler lease alone does not join capture.
// The generation owner must still join its overall completion before replacement.
func (l *CaptureCompilerLease) AllSourcesJoined() bool {
	if len(l.sources) == 0 {
		return false
	}
	for _, source := range l.sources {
		if source.joined == nil || !source.joined.Load() {
			return false
		}
	}
	return true
}

// AllSourcesRetiring reports that every source has entered resource cleanup.
// Explicit compiler revocation never changes physical source state.
func (l *CaptureCompilerLease) AllSourcesRetiring() bool {
	if len(l.sources) == 0 {
		return false
	}
	for _, source := range l.sources {
		if source.closed == nil || !source.closed.Load() {
			return false
		}
	}
	return true
}

// WaitForSourcesJoined waits for physical cleanup only when every source is
// already retiring. It never waits for an active source or treats compiler
// revocation as source retirement. The caller's context controls cancellation;
// the expired compiler's own context does not own source cleanup completion.
func (l *CaptureCompilerLease) WaitForSourcesJoined(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.AllSourcesJoined() {
		return nil
	}
	if !l.AllSourcesRetiring() {
		return ErrCaptureCompilerExpired
	}
	for _, source := range l.sources {
		if source.joined != nil && source.joined.Load() {
			continue
		}
		if source.joinedDone == nil {
			return ErrCaptureCompilerExpired
		}
		select {
		case <-source.joinedDone:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// Close revokes the lease without stopping capture or closing capture handles.
func (l *CaptureCompilerLease) Close() error { l.revoke(); return nil }

func (l *CaptureCompilerLease) revoke() { l.closed.Store(true) }

func (l *CaptureCompilerLease) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.closed.Load() {
		return ErrCaptureCompilerExpired
	}
	if err := l.ctx.Err(); err != nil {
		return errors.Join(ErrCaptureCompilerExpired, err)
	}
	return nil
}

// Compile returns all source programs or an empty result on failure. Compiler
// errors are scrubbed because native diagnostics may contain selector values.
func (l *CaptureCompilerLease) Compile(ctx context.Context, expression string) (CompiledCaptureFilters, error) {
	if err := l.check(ctx); err != nil {
		return CompiledCaptureFilters{}, err
	}
	if strings.IndexByte(expression, 0) >= 0 {
		return CompiledCaptureFilters{}, errors.New("capture filter contains an invalid NUL byte")
	}
	return l.compile(ctx, func(source captureCompilerSource) ([]pcap.BPFInstruction, error) {
		return source.compileExpression(expression)
	})
}

func (source captureCompilerSource) compileExpression(expression string) ([]pcap.BPFInstruction, error) {
	// A file or pipe read may already hold the handle mutex. The compiler
	// needs only its known framing and snaplen in this case.
	if source.offline {
		return pcap.CompileBPFFilter(source.link, source.snaplen, expression)
	}
	return source.handle.CompileBPFFilter(expression)
}

// ValidatePredicate checks all clauses against each concrete source without
// reading a packet or replacing the active filter.
func (l *CaptureCompilerLease) ValidatePredicate(ctx context.Context, predicate bpfutil.Predicate) error {
	_, err := l.compile(ctx, func(source captureCompilerSource) ([]pcap.BPFInstruction, error) {
		if source.handle != nil && source.handle.IsOffline() || source.handle == nil && source.offline {
			_, err := predicate.CompileOffline(source.link, source.snaplen)
			return nil, err
		}
		if len(predicate.All) == 0 && len(predicate.Any) == 0 {
			return nil, nil
		}
		exact, ok := source.installer.(KernelFilterInstaller)
		if source.installer != nil && !ok {
			return nil, ErrKernelPolicyInstallerConflict
		}
		handle := source.handle
		if !handle.IsKernelCapture() || exact != nil {
			// An unrestricted live generation can receive its first managed
			// restriction. A composed eBPF installer also needs a fresh socket to
			// verify its replacement without touching the active program.
			if !source.canOpenKernel {
				return nil, bpfutil.ErrLivePredicateUnsupported
			}
			probe, err := pcap.OpenKernelCapture(source.name, source.snaplen, false, time.Millisecond, pcaptypes.DefaultPcapBufferSize)
			if err != nil {
				return nil, err
			}
			defer probe.Close()
			handle = probe
		}
		instructions, err := compileWirePredicate(handle, &predicate)
		if err != nil {
			return nil, err
		}
		if exact != nil {
			return nil, exact.InstallKernelFilter(ctx, handle, source.name, instructions)
		}
		return nil, handle.ValidateKernelBPFInstructionFilter(instructions)
	})
	return err
}

func (l *CaptureCompilerLease) compile(ctx context.Context, compileSource func(captureCompilerSource) ([]pcap.BPFInstruction, error)) (CompiledCaptureFilters, error) {
	if err := l.check(ctx); err != nil {
		return CompiledCaptureFilters{}, err
	}
	result := CompiledCaptureFilters{GenerationID: l.generation, Sources: make([]CompiledCaptureSourceFilter, 0, len(l.sources))}
	for _, source := range l.sources {
		if err := l.check(ctx); err != nil {
			return CompiledCaptureFilters{}, err
		}
		if source.closed != nil && source.closed.Load() {
			return CompiledCaptureFilters{}, errors.Join(ErrCaptureCompilerExpired, io.EOF)
		}
		instructions, err := compileSource(source)
		if stateErr := l.check(ctx); stateErr != nil {
			return CompiledCaptureFilters{}, stateErr
		}
		if source.closed != nil && source.closed.Load() {
			return CompiledCaptureFilters{}, errors.Join(ErrCaptureCompilerExpired, io.EOF)
		}
		if err != nil {
			if stateErr := l.check(ctx); stateErr != nil {
				return CompiledCaptureFilters{}, stateErr
			}
			if errors.Is(err, io.EOF) {
				return CompiledCaptureFilters{}, errors.Join(ErrCaptureCompilerExpired, err)
			}
			if errors.Is(err, ErrKernelPolicyInstallerConflict) {
				return CompiledCaptureFilters{}, ErrKernelPolicyInstallerConflict
			}
			if errors.Is(err, bpfutil.ErrLivePredicateUnsupported) {
				return CompiledCaptureFilters{}, fmt.Errorf("source %q: %w", source.name, bpfutil.ErrLivePredicateUnsupported)
			}
			return CompiledCaptureFilters{}, fmt.Errorf("compile capture filter for source %q: invalid or unsupported filter for active source", source.name)
		}
		result.Sources = append(result.Sources, CompiledCaptureSourceFilter{SourceIndex: source.index, SourceName: source.name, LinkType: source.link, Snaplen: source.snaplen, Instructions: append([]pcap.BPFInstruction(nil), instructions...)})
	}
	if err := l.check(ctx); err != nil {
		return CompiledCaptureFilters{}, err
	}
	return result, nil
}
