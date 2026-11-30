package pipeline

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var ErrReassemblyClosed = errors.New("reassembly engine is closed")

// ErrReassemblyDrainUnsupported means the factory cannot join nonterminal parser work.
var ErrReassemblyDrainUnsupported = errors.New("reassembly factory does not support nonterminal capture drain")

// StreamFactory owns every stream and worker created for TCP reassembly.
type StreamFactory interface {
	reassembly.StreamFactory
	Shutdown() error
}

// Clock supplies wall time for live stream aging and deterministic tests.
type Clock interface {
	Now() time.Time
	NewTicker(time.Duration) Ticker
}

type Ticker interface {
	C() <-chan time.Time
	Stop()
}

type systemClock struct{}
type systemTicker struct{ *time.Ticker }

func (systemClock) Now() time.Time                   { return time.Now() }
func (systemClock) NewTicker(d time.Duration) Ticker { return systemTicker{time.NewTicker(d)} }
func (t systemTicker) C() <-chan time.Time           { return t.Ticker.C }

type ReassemblyConfig struct {
	// ShardCount is the number of independent TCP assemblers. A flow and its
	// reverse direction always select the same shard. Values below one retain
	// the compatibility default of one shard.
	ShardCount                    int
	FlushInterval                 time.Duration
	IdleTimeout                   time.Duration
	MaxBufferedPagesPerConnection int
	MaxBufferedPagesTotal         int
	Clock                         Clock
}

func DefaultReassemblyConfig() ReassemblyConfig {
	return ReassemblyConfig{
		ShardCount:                    1,
		FlushInterval:                 30 * time.Second,
		IdleTimeout:                   2 * time.Minute,
		MaxBufferedPagesPerConnection: capture.DefaultMaxBufferedPagesPerConnection,
		MaxBufferedPagesTotal:         capture.DefaultMaxBufferedPagesTotal,
		Clock:                         systemClock{},
	}
}

// ReassemblyEngine owns flow-sharded assemblers, their periodic flush loop, and
// their shared factory.
type ReassemblyEngine struct {
	factory StreamFactory
	shards  []*capture.TCPAssembler
	cfg     ReassemblyConfig

	// stateMu is a lifecycle gate. Assembly holds a read lock for the complete
	// selected-shard operation, allowing independent shards to run concurrently
	// while Close excludes new input and waits for in-flight input.
	stateMu sync.RWMutex
	closed  bool

	agingMu           sync.Mutex
	latestCaptureTime time.Time
	captureTimeAging  bool
	captureTimeKnown  bool

	runOnce   sync.Once
	closeOnce sync.Once
	cancel    context.CancelFunc
	done      chan struct{}
	closeErr  error
}

func NewReassemblyEngine(factory StreamFactory, cfg ReassemblyConfig) *ReassemblyEngine {
	defaults := DefaultReassemblyConfig()
	if cfg.ShardCount <= 0 {
		cfg.ShardCount = defaults.ShardCount
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = defaults.FlushInterval
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaults.IdleTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = defaults.Clock
	}
	if cfg.MaxBufferedPagesPerConnection <= 0 {
		cfg.MaxBufferedPagesPerConnection = defaults.MaxBufferedPagesPerConnection
	}
	if cfg.MaxBufferedPagesTotal <= 0 {
		cfg.MaxBufferedPagesTotal = defaults.MaxBufferedPagesTotal
	}
	// A zero per-shard limit would be interpreted by capture as "use the
	// default", multiplying the intended memory bound. Limit the effective
	// shard count instead so every shard receives at least one page and the sum
	// remains exactly MaxBufferedPagesTotal.
	if cfg.ShardCount > cfg.MaxBufferedPagesTotal {
		cfg.ShardCount = cfg.MaxBufferedPagesTotal
	}
	shards := make([]*capture.TCPAssembler, cfg.ShardCount)
	basePages := cfg.MaxBufferedPagesTotal / cfg.ShardCount
	extraPages := cfg.MaxBufferedPagesTotal % cfg.ShardCount
	for i := range shards {
		pages := basePages
		if i < extraPages {
			pages++
		}
		shards[i] = capture.NewTCPAssemblerWithLimits(factory, cfg.MaxBufferedPagesPerConnection, pages)
		if owner, ok := factory.(interface {
			PageRetention() reassembly.PageRetention
		}); ok {
			shards[i].SetPageRetention(owner.PageRetention())
		}
	}
	return &ReassemblyEngine{
		factory: factory,
		shards:  shards,
		cfg:     cfg,
		done:    make(chan struct{}),
	}
}

// Run performs periodic aging until ctx is cancelled or Close is called.
func (e *ReassemblyEngine) Run(ctx context.Context) error {
	started := false
	e.stateMu.Lock()
	if e.closed {
		e.stateMu.Unlock()
		return nil
	}
	e.runOnce.Do(func() {
		started = true
		var runCtx context.Context
		runCtx, e.cancel = context.WithCancel(ctx)
		go e.flushLoop(runCtx)
	})
	e.stateMu.Unlock()
	if !started {
		return errors.New("reassembly engine Run called more than once")
	}
	<-e.done
	return nil
}

func (e *ReassemblyEngine) flushLoop(ctx context.Context) {
	defer close(e.done)
	ticker := e.cfg.Clock.NewTicker(e.cfg.FlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			e.flushOlder()
		}
	}
}

func (e *ReassemblyEngine) flushOlder() {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	if e.closed {
		return
	}
	e.agingMu.Lock()
	defer e.agingMu.Unlock()
	if e.captureTimeAging {
		e.flushReplayOlder()
		return
	}
	at := e.cfg.Clock.Now()
	for _, shard := range e.shards {
		shard.FlushObservedAt(at, e.cfg.IdleTimeout)
	}
}

func (e *ReassemblyEngine) flushReplayOlder() {
	if !e.captureTimeKnown {
		return
	}
	cutoff := e.latestCaptureTime.Add(-e.cfg.IdleTimeout)
	for _, shard := range e.shards {
		shard.FlushCloseAtOrBeforeMatching(cutoff, nil)
	}
}

// FlushOlderThan synchronously releases queued bytes and closes streams older
// than cutoff. Offline callers advance this from capture time before admitting
// the next packet, so expiry does not depend on replay speed or wall time.
func (e *ReassemblyEngine) FlushOlderThan(cutoff time.Time) error {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	if e.closed {
		return ErrReassemblyClosed
	}
	e.flushOlderThan(cutoff)
	return nil
}

// DrainCapture joins parser work admitted before this boundary without EOF.
// The exclusive lifecycle gate excludes feed, aging and Close while the factory
// drains. Parser callbacks must not reenter this engine's feed/lifecycle methods.
func (e *ReassemblyEngine) DrainCapture(ctx context.Context) error {
	return e.drainCapture(ctx, nil)
}

// DrainReplayObservation retires idle TCP state up to the capture high-water
// even when the next source record never enters TCP reassembly. Callers advance
// their downstream protocol clocks only after all resulting callbacks join.
func (e *ReassemblyEngine) DrainReplayObservation(ctx context.Context, at time.Time) error {
	return e.drainCapture(ctx, &at)
}

func (e *ReassemblyEngine) drainCapture(ctx context.Context, replayAt *time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	e.stateMu.Lock()
	defer e.stateMu.Unlock()
	if e.closed {
		return ErrReassemblyClosed
	}
	drain, ok := e.factory.(interface{ DrainCapture(context.Context) error })
	if !ok {
		return ErrReassemblyDrainUnsupported
	}
	if replayAt != nil {
		// No other expiry or feed can hold agingMu under this exclusive gate.
		e.captureTimeAging = true
		if !e.captureTimeKnown || replayAt.After(e.latestCaptureTime) {
			e.latestCaptureTime, e.captureTimeKnown = *replayAt, true
		}
		e.flushReplayOlder()
	}
	return drain.DrainCapture(ctx)
}

// CloseStream retires one exact tuple and native namespace under the engine's
// lifecycle gate. It does not flush unrelated flows or deliver queued bytes.
func (e *ReassemblyEngine) CloseStream(netFlow, transportFlow gopacket.Flow, namespace string) (bool, error) {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	if e.closed {
		return false, ErrReassemblyClosed
	}
	return e.shards[FlowShard(netFlow, transportFlow, len(e.shards))].CloseStream(netFlow, transportFlow, namespace), nil
}

func (e *ReassemblyEngine) flushOlderThan(cutoff time.Time) {
	for _, shard := range e.shards {
		shard.FlushCloseOlderThan(cutoff)
	}
}

// FlowHash returns a direction-independent hash over both network and transport
// endpoints. Both gopacket flow hashes are direction-independent, so reversing
// the complete TCP tuple produces the same result.
func FlowHash(netFlow, transportFlow gopacket.Flow) uint64 {
	// Mix the two component hashes before combining them. A plain XOR has poor
	// low-bit distribution for similarly shaped IP and port flows because
	// FastHash uses the same combiner for both endpoint pairs.
	return mixFlowHash(netFlow.FastHash()) ^ bits.RotateLeft64(mixFlowHash(transportFlow.FastHash()), 1)
}

func mixFlowHash(value uint64) uint64 {
	value ^= value >> 30
	value *= 0xbf58476d1ce4e5b9
	value ^= value >> 27
	value *= 0x94d049bb133111eb
	return value ^ (value >> 31)
}

// FlowShard selects the stable shard for a bidirectional flow.
func FlowShard(netFlow, transportFlow gopacket.Flow, shardCount int) int {
	if shardCount <= 1 {
		return 0
	}
	return int(FlowHash(netFlow, transportFlow) % uint64(shardCount))
}

// Assemble decodes and feeds a TCP envelope. Non-TCP envelopes are rejected.
func (e *ReassemblyEngine) Assemble(env *PacketEnvelope) error {
	return e.AssembleWithContext(env, nil)
}

// AssembleWithContext preserves immutable packet provenance through queued TCP
// bytes, including EOF delivery. A nil context retains timestamp-only behavior.
func (e *ReassemblyEngine) AssembleWithContext(env *PacketEnvelope, ac reassembly.AssemblerContext) error {
	if env == nil {
		return errors.New("cannot assemble nil packet envelope")
	}
	packet := env.Packet()
	if packet == nil || packet.NetworkLayer() == nil {
		return errors.New("packet has no network layer")
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return errors.New("packet is not TCP")
	}
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	if e.closed {
		return ErrReassemblyClosed
	}
	if env.Source.Kind == SourcePCAPReplay {
		// Keep expiry and admission in record order. Periodic maintenance must
		// not race between the high-water update and this record's assembly.
		e.agingMu.Lock()
		defer e.agingMu.Unlock()
		at, known := env.CaptureTime, true
		if owner, ok := ac.(interface{ ReassemblyObservationTime() (time.Time, bool) }); ok {
			at, known = owner.ReassemblyObservationTime()
		}
		if known && (!e.captureTimeKnown || at.After(e.latestCaptureTime)) {
			e.latestCaptureTime = at
			e.captureTimeKnown = true
		}
		// Replay mode is known independently of clock availability. Before its
		// first timed observation, maintenance must not substitute wall time.
		e.captureTimeAging = true
		e.flushReplayOlder()
	}
	netFlow := packet.NetworkLayer().NetworkFlow()
	shard := e.shards[FlowShard(netFlow, tcp.TransportFlow(), len(e.shards))]
	if env.Source.Kind == SourcePCAPReplay {
		if ac == nil {
			shard.Assemble(netFlow, tcp, env.CaptureTime)
		} else {
			shard.AssembleWithContext(netFlow, tcp, ac)
		}
	} else {
		if ac == nil {
			ac = reassemblyTimestampContext{info: gopacket.CaptureInfo{Timestamp: env.CaptureTime}}
		}
		shard.AssembleWithContextObserved(netFlow, tcp, ac, e.cfg.Clock.Now(), e.cfg.IdleTimeout)
	}
	env.Stages = env.Stages.With(StageReassembled)
	return nil
}

// AssembleTCP is a transition adapter for capture sites that already decoded the
// packet. New pipeline stages should pass a PacketEnvelope to Assemble.
func (e *ReassemblyEngine) AssembleTCP(netFlow gopacket.Flow, tcp *layers.TCP, ts time.Time) error {
	if tcp == nil {
		return errors.New("cannot assemble nil TCP layer")
	}
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	if e.closed {
		return ErrReassemblyClosed
	}
	shard := e.shards[FlowShard(netFlow, tcp.TransportFlow(), len(e.shards))]
	// The transition adapter carries no source kind. Once replay was selected
	// by an envelope, keep its capture-time domain rather than substituting wall time.
	e.agingMu.Lock()
	if e.captureTimeAging {
		defer e.agingMu.Unlock()
		if !e.captureTimeKnown || ts.After(e.latestCaptureTime) {
			e.latestCaptureTime, e.captureTimeKnown = ts, true
		}
		e.flushReplayOlder()
		shard.Assemble(netFlow, tcp, ts)
	} else {
		e.agingMu.Unlock()
		shard.AssembleWithContextObserved(netFlow, tcp, reassemblyTimestampContext{info: gopacket.CaptureInfo{Timestamp: ts}}, e.cfg.Clock.Now(), e.cfg.IdleTimeout)
	}
	return nil
}

type reassemblyTimestampContext struct{ info gopacket.CaptureInfo }

func (c reassemblyTimestampContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }

func (e *ReassemblyEngine) LimitStats() capture.ReassemblyLimitSnapshot {
	var total capture.ReassemblyLimitSnapshot
	for _, shard := range e.shards {
		stats := shard.LimitStats()
		total.BufferedPageLimitReleases += stats.BufferedPageLimitReleases
		total.MissingSequenceBytes += stats.MissingSequenceBytes
		total.NormalDiscontinuities += stats.NormalDiscontinuities
		total.NormalMissingBytes += stats.NormalMissingBytes
		total.ExplicitFlushDiscontinuities += stats.ExplicitFlushDiscontinuities
		total.ExplicitFlushMissingBytes += stats.ExplicitFlushMissingBytes
		total.ConflictingOverlapEvents += stats.ConflictingOverlapEvents
		total.ConflictingOverlapBytes += stats.ConflictingOverlapBytes
	}
	return total
}

// BufferedPageLimits returns the per-connection cap and exact global page cap.
func (e *ReassemblyEngine) BufferedPageLimits() (int, int) {
	return e.cfg.MaxBufferedPagesPerConnection, e.cfg.MaxBufferedPagesTotal
}

func (e *ReassemblyEngine) ShardCount() int { return len(e.shards) }

// Close prevents new input, drains streams, shuts down the factory, and waits.
func (e *ReassemblyEngine) Close() error {
	e.closeOnce.Do(func() {
		e.stateMu.Lock()
		e.closed = true
		for _, shard := range e.shards {
			shard.FlushAll()
		}
		e.stateMu.Unlock()
		if e.cancel != nil {
			e.cancel()
			<-e.done
		} else {
			close(e.done)
		}
		if err := e.factory.Shutdown(); err != nil {
			e.closeErr = fmt.Errorf("shutdown reassembly stream factory: %w", err)
		}
	})
	return e.closeErr
}
