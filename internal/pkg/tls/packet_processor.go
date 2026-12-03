//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"context"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// PacketProcessorConfig projects existing shared application/native limits.
// Every limit is supplied by the owning capture; no independent pool is created.
type PacketProcessorConfig struct {
	MaxBytes                                     uint64
	MaxSessions, MaxPackets, MaxApplicationBytes int
	Ports                                        []uint16
	MaxAge                                       time.Duration
	ObservationClock                             *observationclock.Clock
}
type PacketProcessorStats struct {
	RetainedBytes                                   uint64
	RetainedPackets, ActiveSessions                 int
	ProcessedPackets, ForwardedPackets, LostPackets uint64
	FirstFailure                                    string
	CountersSaturated                               bool
}
type packetQuota struct {
	mu          sync.Mutex
	used, limit uint64
}

func (q *packetQuota) reserve(n uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n > q.limit-q.used {
		return false
	}
	q.used += n
	return true
}
func (q *packetQuota) release(n uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if n > q.used {
		panic("TLS release exceeds reservation")
	}
	q.used -= n
}
func (q *packetQuota) available() uint64 { q.mu.Lock(); defer q.mu.Unlock(); return q.limit - q.used }
func (q *packetQuota) retained() uint64  { q.mu.Lock(); defer q.mu.Unlock(); return q.used }

type PacketProcessor struct {
	ingress                      sync.Mutex
	publicationMu                sync.Mutex
	finitePublish                bool
	publication                  packetPublication
	cfg                          PacketProcessorConfig
	provider                     PacketSelectionProvider
	quota                        *packetQuota
	assembler                    *capture.TCPAssembler
	ctx                          context.Context
	streams                      *packetStream
	rawHead, rawTail             *packetOriginal
	jobs, jobsTail               *packetFrame
	current                      *packetOriginal
	retained                     *atomic.Int64
	active                       int
	nextGeneration               uint64
	stats                        PacketProcessorStats
	clock                        *observationclock.Clock
	now, final                   time.Time
	nowKnown, finalKnown, closed bool
	closing                      atomic.Bool
	finishOnce                   sync.Once
	finishDone                   chan struct{}
	janitorCancel                context.CancelFunc
	workers                      sync.WaitGroup
	fixed                        uint64
}
type packetWindow struct {
	sequence reassembly.Sequence
	position int64
	known    bool
}
type packetStream struct {
	owner                                  *PacketProcessor
	next                                   *packetStream
	originals                              *packetOriginal
	generation                             uint64
	namespace                              string
	scope, prefix                          observationscope.Scope
	netFlow, tcpFlow                       gopacket.Flow
	halves                                 [2]packetHalf
	windows                                [2]packetWindow
	last                                   time.Time
	lastKnown                              bool
	terminal, failed, nativeDone, reported bool
	reason                                 string
	charge                                 uint64
}
type packetHalf struct {
	buffer   []byte
	capacity uint64
	start    reassembly.Sequence
	framer   StreamFramer[packetContext]
}
type packetOriginal struct {
	mu                                                                                                              sync.Mutex
	next, streamNext                                                                                                *packetOriginal
	stream                                                                                                          *packetStream
	info                                                                                                            capture.PacketInfo
	snapshot                                                                                                        PacketSelectionSnapshot
	sequence                                                                                                        reassembly.Sequence
	position                                                                                                        int64
	direction                                                                                                       reassembly.TCPFlowDirection
	payload, covered                                                                                                int
	coverage                                                                                                        []byte
	pending                                                                                                         bool
	edges                                                                                                           *packetEdge
	charge                                                                                                          uint64
	refs                                                                                                            int
	published, terminal, failed, ordered, independentTried, lossReported, unavailable, discarded, selectionRejected bool
	reason                                                                                                          string
	quota                                                                                                           *packetQuota
	retained                                                                                                        *atomic.Int64
}
type packetEdge struct {
	next  *packetEdge
	proof *packetProof
}
type packetProof struct {
	value  PacketMessageProof
	refs   int
	ranges []StreamRange
	charge uint64
}
type packetFrame struct {
	next    *packetFrame
	stream  *packetStream
	message PacketMessage
	charge  uint64
}

func (cfg PacketProcessorConfig) Validate() error {
	if cfg.MaxBytes == 0 || cfg.MaxBytes > math.MaxInt || cfg.MaxSessions <= 0 || cfg.MaxPackets < 0 || cfg.MaxApplicationBytes < 5 || cfg.MaxApplicationBytes > math.MaxInt/16 || cfg.MaxAge <= 0 || len(cfg.Ports) == 0 {
		return fmt.Errorf("invalid TLS packet processor configuration")
	}
	for _, port := range cfg.Ports {
		if port == 0 {
			return fmt.Errorf("TLS packet ports must be nonzero")
		}
	}
	if len(cfg.Ports) > math.MaxInt/2 {
		return fmt.Errorf("TLS port configuration size overflow")
	}
	minimum := packetFixedBytes(cfg) + uint64(unsafe.Sizeof(packetStream{})+unsafe.Sizeof(packetOriginal{})+unsafe.Sizeof(packetProof{})+unsafe.Sizeof(packetEdge{})) + uint64(reassembly.ConnectionRetentionBytes()+capture.ObservedStreamRetentionBytes()+reassembly.PageRetentionBytes(1))
	if cfg.MaxBytes < minimum {
		return fmt.Errorf("TLS packet byte limit is below minimum native reservation %d", minimum)
	}
	return nil
}

// A single ingress-owned scratch reservation remains available even when raw
// originals/pages fill the rest of the allowance. This permits exact failure
// fencing without allocating an uncharged namespace or affecting sibling flows.
// Existing Scope representability bounds supply the maximum text/vector sizes.
// Eight text extents cover cloned facts, LocalKey old/new backing and string,
// joined-key old/new backing and string, and checked-prefix construction.
func packetNamespaceScratch() uint64 {
	text := 5*observationscope.MaxIdentifierBytes + 2*observationscope.MaxEncapsulationBytes + 256
	return uint64(text)*8 + 2*uint64(unsafe.Sizeof(observationscope.Facts{})) + 2*uint64(observationscope.MaxEncapsulationLayers)*uint64(unsafe.Sizeof(observationscope.Layer{})) + uint64(unsafe.Sizeof(packetContext{}))
}
func packetFixedBytes(cfg PacketProcessorConfig) uint64 {
	return packetNamespaceScratch() + uint64(unsafe.Sizeof(PacketProcessor{})+unsafe.Sizeof(packetQuota{})+unsafe.Sizeof(atomic.Int64{})+unsafe.Sizeof(capture.TCPAssembler{})+unsafe.Sizeof(reassembly.StreamPool{})+unsafe.Sizeof(reassembly.Assembler{})) + uint64(len(cfg.Ports))*2
}
func NewPacketProcessor(ctx context.Context, provider PacketSelectionProvider, cfg PacketProcessorConfig) (*PacketProcessor, error) {
	if ctx == nil || provider == nil {
		return nil, fmt.Errorf("TLS context and selection provider are required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	fixed := packetFixedBytes(cfg)
	q := &packetQuota{limit: cfg.MaxBytes}
	if !q.reserve(fixed) {
		return nil, fmt.Errorf("TLS descriptor reservation refused")
	}
	cfg.Ports = slices.Clone(cfg.Ports)
	p := &PacketProcessor{ctx: ctx, cfg: cfg, provider: provider, quota: q, retained: &atomic.Int64{}, finishDone: make(chan struct{}), fixed: fixed}
	p.assembler = capture.NewTCPAssembler(packetFactory{p})
	p.assembler.SetPageRetention(p)
	return p, nil
}

// TLSPacketLossReporter identifies the sink for capture reconstruction loss.
func (p *PacketProcessor) TLSPacketLossReporter() PacketLossReporter {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	reporter, _ := p.provider.(PacketLossReporter)
	return reporter
}

func (p *PacketProcessor) SupportedCaptureFilterTypes() []string {
	return []string{"bpf", "ip_address", "tls_sni", "tls_ja3", "tls_ja3s", "tls_ja4"}
}
func (p *PacketProcessor) PreservesSelectionLifetimes() bool { return true }
func (p *PacketProcessor) reserve(n uint64) bool             { return p.quota.reserve(n) }
func (p *PacketProcessor) release(n uint64)                  { p.quota.release(n) }
func (p *PacketProcessor) available() int                    { return int(p.quota.available()) }
func (p *PacketProcessor) addCounter(counter *uint64, n uint64) {
	if n > math.MaxUint64-*counter {
		*counter = math.MaxUint64
		p.stats.CountersSaturated = true
	} else {
		*counter += n
	}
}
func (p *PacketProcessor) fault(reason string, count uint64) {
	if p.stats.FirstFailure == "" {
		p.stats.FirstFailure = reason
	}
	p.addCounter(&p.stats.LostPackets, count)
	if r, ok := p.provider.(PacketLossReporter); ok {
		r.RecordTLSLoss(reason, count)
	}
}
func (p *PacketProcessor) Stats() PacketProcessorStats {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	r := p.stats
	r.RetainedBytes = p.quota.retained()
	r.RetainedPackets = int(p.retained.Load())
	r.ActiveSessions = p.active
	return r
}
func (p *PacketProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() || p.ctx.Err() != nil || info.Packet == nil {
		return false
	}
	p.addCounter(&p.stats.ProcessedPackets, 1)
	replay := capture.ExpiryClockDomain(info) != 0
	if p.clock != nil && p.clock.Replay() != replay || p.cfg.ObservationClock != nil && p.cfg.ObservationClock.Replay() != replay {
		p.fault("clock_source", 1)
		return false
	}
	if p.clock == nil {
		p.clock = p.cfg.ObservationClock
		if p.clock == nil {
			if replay {
				p.clock = observationclock.NewReplay()
			} else {
				p.clock = observationclock.NewLive(nil)
			}
		}
	}
	if !p.clock.Replay() || info.ObservationTimeKnown {
		p.clock.Advance(info.ObservationTime)
	}
	p.nowKnown = p.clock.Known()
	if p.nowKnown {
		p.now = p.clock.Now()
		p.expire()
	}
	p.startJanitorLocked()
	p.drainFrames()
	p.retireReady()
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok || !slices.Contains(p.cfg.Ports, uint16(tcp.SrcPort)) && !slices.Contains(p.cfg.Ports, uint16(tcp.DstPort)) {
		return false
	}
	o, err := p.retain(info, len(tcp.Payload))
	if err != nil {
		p.fault("retention_limit", 1)
		p.fenceInput(info)
		p.retireReady()
		return false
	}
	context, valid := p.context(info)
	if valid {
		defer p.release(context.workspace)
	}
	if !valid {
		o.terminal = true
		o.failed = true
		o.reason = "invalid"
	} else {
		p.current = o
		p.assembler.AssembleWithContext(info.Packet.NetworkLayer().NetworkFlow(), tcp, context)
		p.current = nil
		if o.stream == nil {
			o.terminal = true
			o.failed = len(tcp.Payload) > 0
		}
		if len(tcp.Payload) == 0 {
			o.terminal = true
		}
	}
	p.drainFrames()
	p.reconcilePending()
	p.retireReady()
	return false
}
func (p *PacketProcessor) expire() {
	for s := p.streams; s != nil; {
		next := s.next
		if !s.nativeDone {
			if !s.lastKnown {
				s.last = p.now
				s.lastKnown = true
			}
			if !p.now.Before(s.last.Add(p.cfg.MaxAge)) {
				s.fail("expired")
				p.assembler.CloseStream(s.netFlow, s.tcpFlow, s.namespace)
			}
		}
		s = next
	}
}
func (p *PacketProcessor) AdvanceReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() {
		return fmt.Errorf("TLS capture is closed")
	}
	if p.clock == nil {
		p.clock = p.cfg.ObservationClock
		if p.clock == nil {
			p.clock = observationclock.NewReplay()
		}
	}
	if !p.clock.Replay() {
		return fmt.Errorf("TLS live capture cannot accept replay progress")
	}
	p.now = p.clock.Advance(at)
	p.nowKnown = true
	p.expire()
	p.drainFrames()
	p.reconcilePending()
	p.retireReady()
	return nil
}
func (p *PacketProcessor) RecordFinalReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() {
		return fmt.Errorf("TLS capture is closed")
	}
	if !p.finalKnown || at.After(p.final) {
		p.final = at
		p.finalKnown = true
	}
	return nil
}
func (p *PacketProcessor) AdvanceObservation() error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() {
		return fmt.Errorf("TLS capture is closed")
	}
	if p.clock == nil || p.clock.Replay() {
		return nil
	}
	p.now = p.clock.Now()
	p.nowKnown = true
	p.expire()
	p.drainFrames()
	p.reconcilePending()
	p.retireReady()
	return nil
}
func (p *PacketProcessor) startJanitorLocked() {
	if p.janitorCancel != nil || p.clock.Replay() {
		return
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.janitorCancel = cancel
	p.workers.Add(1)
	go func() {
		defer p.workers.Done()
		ticker := time.NewTicker(p.cfg.MaxAge)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if p.AdvanceObservation() != nil {
					return
				}
			}
		}
	}()
}
func (p *PacketProcessor) FinishCapture(ctx context.Context) error {
	p.finishOnce.Do(func() {
		p.closing.Store(true)
		go func() {
			defer close(p.finishDone)
			p.ingress.Lock()
			p.closed = true
			if p.janitorCancel != nil {
				p.janitorCancel()
			}
			p.ingress.Unlock()
			p.workers.Wait()
			p.ingress.Lock()
			if p.finalKnown && p.clock != nil && p.clock.Replay() {
				p.now = p.clock.Advance(p.final)
				p.nowKnown = true
				p.expire()
			}
			p.assembler.FlushAll()
			p.drainFrames()
			for o := p.rawHead; o != nil; o = o.next {
				o.terminal = true
				if o.covered < o.payload || o.pending {
					o.failed = true
				}
			}
			p.reconcilePending()
			p.retireReady()
			p.ingress.Unlock()
			p.DrainFinitePublication(p.ctx)
			p.ingress.Lock()
			defer p.ingress.Unlock()
			p.current = nil
			p.assembler = nil
			p.provider = nil
			p.cfg.Ports = nil
			p.release(p.fixed)
			p.fixed = 0
		}()
	})
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-p.finishDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *PacketProcessor) Close() {
	if err := p.FinishCapture(context.Background()); err != nil {
		logger.Error("Close TLS packet capture", "operation", "close", "error", err)
	}
}
