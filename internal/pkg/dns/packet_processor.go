package dns

import (
	"context"
	"encoding/binary"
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
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
)

// PacketProcessorConfig projects existing capture and DNS resource limits into
// one capture-owned allowance shared by raw originals, framing, and correlation.
type PacketProcessorConfig struct {
	MaxBytes                uint64
	MaxSessions, MaxPackets int
	Ports                   []uint16
	UDPOnly                 bool
	MaxAge                  time.Duration
	ObservationClock        *observationclock.Clock
	Correlation             *CorrelationConfig
}
type PacketProcessorStats struct {
	RetainedBytes                                   uint64
	RetainedPackets, ActiveSessions                 int
	ProcessedPackets, ForwardedPackets, LostPackets uint64
	FirstFailure                                    string
	CountersSaturated                               bool
}
type PacketProcessor struct {
	ingress        sync.Mutex
	publicationMu  sync.Mutex
	finitePublish  bool
	publication    packetPublication
	cfg            PacketProcessorConfig
	provider       PacketSelectionProvider
	tracker        *QueryTracker
	ctx            context.Context
	closed         bool
	streams        *packetStream
	jobs, jobsTail *packetFrame
	rawHead        *packetOriginal
	retained       *atomic.Int64
	stats          PacketProcessorStats
	final          time.Time
	finalKnown     bool
	now            time.Time
	nowKnown       bool
	clock          *observationclock.Clock
	rawTail        *packetOriginal
	janitorCancel  context.CancelFunc
	workers        sync.WaitGroup
	finishOnce     sync.Once
	finishDone     chan struct{}
	closing        atomic.Bool
	fixed          uint64
	currentInfo    capture.PacketInfo
}
type packetStream struct {
	next             *packetStream
	generation       uint64
	originals        *packetOriginal
	terminal, failed bool
	charge           uint64
	windows          [2]packetWindow
	reported         bool
	reason           string
}
type packetOriginal struct {
	mu                           sync.Mutex
	next, streamNext             *packetOriginal
	stream                       *packetStream
	info                         capture.PacketInfo
	snapshot                     PacketSelectionSnapshot
	sequence                     reassembly.Sequence
	position                     int64
	exactMetadata                bool
	correlated                   bool
	rtt                          int64
	tunneling, entropy           float64
	direction                    reassembly.TCPFlowDirection
	payload, covered             int
	edges                        *packetEdge
	charge                       uint64
	refs                         int
	published, terminal, failed  bool
	ordered, independentTried    bool
	lossReported                 bool
	unavailable                  bool
	discarded, selectionRejected bool
	reason                       string
	quota                        *Correlator
	retained                     *atomic.Int64
}
type packetEdge struct {
	next     *packetEdge
	proof    *packetProof
	sequence reassembly.Sequence
	bytes    int
}
type packetProof struct {
	value  PacketMessageProof
	refs   int
	charge uint64
}
type packetFrame struct {
	next    *packetFrame
	stream  *packetStream
	message PacketMessage
	charge  uint64
}

func NewPacketProcessor(ctx context.Context, provider PacketSelectionProvider, cfg PacketProcessorConfig) (*PacketProcessor, error) {
	if ctx == nil || provider == nil {
		return nil, fmt.Errorf("DNS context and selection provider are required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	correlation := DefaultCorrelationConfig()
	if cfg.Correlation != nil {
		correlation = *cfg.Correlation
	}
	correlation, err := NormalizeCorrelationConfig(correlation)
	if err != nil {
		return nil, err
	}
	q, err := NewQueryTracker(TrackerConfig{MaxBytes: correlation.MaxBytes, MaxPending: correlation.MaxPending, MaxAge: correlation.MaxAge})
	if err != nil {
		return nil, err
	}
	q.correlator.totalLimit = cfg.MaxBytes
	fixed := packetProcessorFixedBytes(cfg)
	if !q.correlator.reserveFraming(fixed) {
		return nil, fmt.Errorf("DNS processor descriptor reservation refused")
	}
	cfg.Ports = slices.Clone(cfg.Ports)
	cfg.Correlation = &correlation
	p := &PacketProcessor{ctx: ctx, cfg: cfg, provider: provider, tracker: q, finishDone: make(chan struct{}), fixed: fixed, retained: &atomic.Int64{}}
	q.packetOwner = p
	return p, nil
}

// DNSPacketLossReporter identifies the owner receiving this processor's loss observations.
func (p *PacketProcessor) DNSPacketLossReporter() PacketLossReporter {
	reporter, _ := p.provider.(PacketLossReporter)
	return reporter
}

func (p *PacketProcessor) SupportedCaptureFilterTypes() []string {
	return []string{"bpf", "ip_address", "dns_domain"}
}
func (p *PacketProcessor) PreservesSelectionLifetimes() bool { return true }
func (p *PacketProcessor) available() int {
	c := p.tracker.correlator
	c.mu.Lock()
	defer c.mu.Unlock()
	return int(c.totalLimit - c.externalBytes - c.stats.Bytes)
}
func (p *PacketProcessor) reserve(n uint64) bool { return p.tracker.correlator.reserveFraming(n) }
func (p *PacketProcessor) release(n uint64)      { p.tracker.correlator.releaseFraming(n) }
func (p *PacketProcessor) fault(reason string, count uint64) {
	if p.stats.FirstFailure == "" {
		p.stats.FirstFailure = reason
	}
	p.addCounter(&p.stats.LostPackets, count)
	if report, ok := p.provider.(PacketLossReporter); ok {
		report.RecordDNSLoss(reason, count)
	}
}
func (p *PacketProcessor) Stats() PacketProcessorStats {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	result := p.stats
	result.RetainedBytes = p.tracker.Stats().RetainedBytes
	result.ActiveSessions = p.tracker.Stats().TCP.ActiveConnections
	result.RetainedPackets = int(p.retained.Load())
	return result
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
			if capture.ExpiryClockDomain(info) == 0 {
				p.clock = observationclock.NewLive(nil)
			} else {
				p.clock = observationclock.NewReplay()
			}
		}
	}
	if !p.clock.Replay() || info.ObservationTimeKnown {
		p.clock.Advance(info.ObservationTime)
	}
	p.startJanitorLocked()
	p.nowKnown = p.clock.Known()
	if p.nowKnown {
		p.now = p.clock.Now()
		p.tracker.Advance(p.now)
	}
	p.drainFrames()
	p.retireReady()
	packet := info.Packet
	if packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return false
	}
	var payload int
	switch layer := packet.TransportLayer().(type) {
	case *layers.UDP:
		if !slices.Contains(p.cfg.Ports, uint16(layer.SrcPort)) && !slices.Contains(p.cfg.Ports, uint16(layer.DstPort)) {
			return false
		}
		payload = len(layer.Payload)
	case *layers.TCP:
		if p.cfg.UDPOnly || !slices.Contains(p.cfg.Ports, uint16(layer.SrcPort)) && !slices.Contains(p.cfg.Ports, uint16(layer.DstPort)) {
			return false
		}
		payload = len(layer.Payload)
	default:
		return false
	}
	original, err := p.retain(info, payload)
	if err != nil {
		p.fault("retention_limit", 1)
		p.fenceRefusedInput(info)
		p.retireReady()
		return false
	}
	// Independently captured IP/unfiltered evidence may publish now. The graph
	// retains its own reference until all semantic dependencies have settled.

	context, contextValid := p.captureContext(info)
	if !contextValid {
		original.terminal, original.failed = true, true
		original.reason = "source_context"
		p.retireReady()
		return false
	}
	if tcp, ok := packet.TransportLayer().(*layers.TCP); ok {
		p.tracker.observeTCPOriginal(context.scope, packet, nil, original, info, &context)
		if original.stream == nil {
			original.terminal = true
			original.failed = true
		}
		if len(tcp.Payload) == 0 {
			original.terminal = true
		}
	} else {
		wire, valid := PacketWire(packet)
		original.terminal = true
		if valid {
			workspace := dnsPacketDecodeWorkspace(wire)
			if !p.reserve(workspace) {
				original.failed = true
				original.reason = "decode_limit"
			} else {
				metadata := NewParser().ParseRaw(wire)
				if metadata != nil {
					p.currentInfo = info
					p.tracker.ObservePacket(context.scope, packet, metadata)
					p.currentInfo = capture.PacketInfo{}
					p.completeUDP(original, wire, metadata, context)
				} else {
					original.failed = true
				}
				p.release(workspace)
			}
		} else {
			original.failed = true
		}
	}
	p.drainFrames()
	p.retireReady()
	return false
}
func (p *PacketProcessor) AdvanceReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() {
		return fmt.Errorf("DNS capture is closed")
	}
	if p.clock == nil {
		p.clock = p.cfg.ObservationClock
		if p.clock == nil {
			p.clock = observationclock.NewReplay()
		}
	}
	if !p.clock.Replay() {
		return fmt.Errorf("DNS live capture cannot accept replay progress")
	}
	p.now = p.clock.Advance(at)
	p.nowKnown = true
	p.tracker.Advance(p.now)
	p.drainFrames()
	p.retireReady()
	return nil
}
func (p *PacketProcessor) RecordFinalReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() {
		return fmt.Errorf("DNS capture is closed")
	}
	if !p.finalKnown || at.After(p.final) {
		p.final, p.finalKnown = at, true
	}
	return nil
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
			if p.finalKnown {
				if p.clock == nil {
					p.clock = p.cfg.ObservationClock
				}
				if p.clock != nil && p.clock.Replay() {
					p.now = p.clock.Advance(p.final)
					p.nowKnown = true
					p.tracker.Advance(p.now)
					p.drainFrames()
					p.retireReady()
				}
			}
			p.tracker.mu.Lock()
			p.tracker.closeTCP()
			p.tracker.mu.Unlock()
			p.drainFrames()
			for o := p.rawHead; o != nil; o = o.next {
				o.terminal = true
				if o.covered < o.payload {
					o.failed = true
				}
			}
			p.retireReady()
			p.ingress.Unlock()
			p.DrainFinitePublication(p.ctx)
			p.ingress.Lock()
			defer p.ingress.Unlock()
			p.tracker.Stop()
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
		logger.Error("Close DNS packet capture", "operation", "close", "error", err)
	}
}

// AdvanceObservation drives live idle expiry from the same immutable owned
// monotonic clock as packet admission; it never samples packet capture time.
func (p *PacketProcessor) AdvanceObservation() error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.closing.Load() {
		return fmt.Errorf("DNS capture is closed")
	}
	if p.clock == nil || p.clock.Replay() {
		return nil
	}
	p.now = p.clock.Now()
	p.nowKnown = true
	p.tracker.Advance(p.now)
	p.drainFrames()
	p.retireReady()
	return nil
}
func (p *PacketProcessor) startJanitorLocked() {
	if p.janitorCancel != nil || p.clock == nil || p.clock.Replay() || p.closed {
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
				if err := p.AdvanceObservation(); err != nil {
					return
				}
			}
		}
	}()
}
func (p *PacketProcessor) newStream(generation uint64) *packetStream {
	cost := uint64(unsafe.Sizeof(packetStream{}))
	if !p.reserve(cost) {
		return nil
	}
	s := &packetStream{generation: generation, charge: cost, next: p.streams}
	p.streams = s
	return s
}

type packetWindow struct {
	sequence reassembly.Sequence
	position int64
	known    bool
}

func (p *PacketProcessor) bind(s *packetStream, o *packetOriginal, tcp *layers.TCP, direction reassembly.TCPFlowDirection, nextSequence reassembly.Sequence) bool {
	if o == nil || o.stream != nil {
		return true
	}
	sequence := reassembly.Sequence(tcp.Seq)
	if tcp.SYN {
		sequence = sequence.Add(1)
	}
	i := 0
	if direction == reassembly.TCPDirServerToClient {
		i = 1
	}
	window := &s.windows[i]
	position := int64(0)
	if window.known {
		delta := int64(window.sequence.Difference(sequence))
		if delta > 0 && window.position > math.MaxInt64-delta || delta < 0 && window.position < math.MinInt64-delta {
			return false
		}
		position = window.position + delta
	}
	if position > math.MaxInt64-int64(o.payload) {
		return false
	}
	lo, hi := position, position+int64(o.payload)
	for old := s.originals; old != nil; old = old.streamNext {
		if old.direction == direction && old.payload > 0 {
			lo = min(lo, old.position)
			hi = max(hi, old.position+int64(old.payload))
		}
	}
	if hi > lo && hi-lo-1 >= 1<<31 {
		return false
	}
	if !window.known || position > window.position {
		*window = packetWindow{sequence: sequence, position: position, known: true}
	}
	if !p.classifyConsumed(s, o, direction, sequence, nextSequence) {
		return false
	}
	o.stream = s
	o.direction = direction
	o.sequence = sequence
	o.position = position
	o.streamNext = s.originals
	s.originals = o
	return true
}
func (p *PacketProcessor) endStream(s *packetStream, failed bool) {
	if s == nil {
		return
	}
	s.terminal = true
	s.failed = s.failed || failed
	for o := s.originals; o != nil; o = o.streamNext {
		o.terminal = true
		if failed {
			o.failed = true
		}
	}
}
func packetIntervals(a reassembly.Sequence, alen int, b reassembly.Sequence, blen int) (int, int) {
	offset := a.Difference(b)
	return max(0, offset), min(alen, offset+blen)
}

// queueFrame retains completion facts under the already configured shared
// ledger. Providers run only after the tracker mutex has been released.
func (p *PacketProcessor) queueFrame(s *packetStream, message PacketMessage, workspace uint64) bool {
	// A queued completion may outlive its stream. Charge its immutable source
	// backing independently rather than relying on the stream's ownership.
	cost := uint64(unsafe.Sizeof(packetFrame{})) + uint64(len(message.Wire)) + workspace + uint64(message.ObservationScope.RetainedTextBytes()+message.CheckedEncapsulationScope.RetainedTextBytes())
	if !p.reserve(cost) {
		return false
	}
	message.Wire = slices.Clone(message.Wire)
	frame := &packetFrame{stream: s, message: message, charge: cost}
	if p.jobsTail != nil {
		p.jobsTail.next = frame
	} else {
		p.jobs = frame
	}
	p.jobsTail = frame
	return true
}
func (p *PacketProcessor) completeUDP(o *packetOriginal, wire []byte, m *types.DNSMetadata, context dnsTCPContext) {
	// A UDP original supplies exactly one complete message.
	message := PacketMessage{Wire: wire, Metadata: m, FrameBytes: len(wire), CaptureInfo: context.ci, TimestampKnown: context.physicalKnown, ObservationScope: context.scope, CheckedEncapsulationScope: context.prefix}
	p.selectFrame(nil, o, message)
}
func (p *PacketProcessor) drainFrames() {
	for p.jobs != nil {
		frame := p.jobs
		p.jobs = frame.next
		if p.jobs == nil {
			p.jobsTail = nil
		}
		p.selectFrame(frame.stream, nil, frame.message)
		frame.message = PacketMessage{}
		frame.stream = nil
		p.release(frame.charge)
	}
}

// Validate is pure and runs before capture or persistent output activation.
func (cfg PacketProcessorConfig) Validate() error {
	if cfg.MaxBytes == 0 || cfg.MaxBytes > math.MaxInt || cfg.MaxSessions <= 0 || cfg.MaxPackets < 0 || cfg.MaxAge <= 0 || len(cfg.Ports) == 0 {
		return fmt.Errorf("invalid DNS packet processor configuration")
	}
	if len(cfg.Ports) > (math.MaxInt-int(unsafe.Sizeof(PacketProcessor{})+unsafe.Sizeof(QueryTracker{})+unsafe.Sizeof(Correlator{})))/2 {
		return fmt.Errorf("DNS port configuration size overflow")
	}
	for _, port := range cfg.Ports {
		if port == 0 {
			return fmt.Errorf("DNS packet ports must be nonzero")
		}
	}
	minimum := packetProcessorFixedBytes(cfg) + uint64(8192+12*32) + uint64(unsafe.Sizeof(packetOriginal{})+unsafe.Sizeof(packetProof{})+unsafe.Sizeof(packetEdge{})) + 14 + 20 + 8 + 12
	if !cfg.UDPOnly {
		minimum += uint64(unsafe.Sizeof(nativeDNSTracker{})+unsafe.Sizeof(dnsTCPStream{})+unsafe.Sizeof(packetStream{})) + uint64(reassembly.ConnectionRetentionBytes()+capture.ObservedStreamRetentionBytes()) + uint64(reassembly.PageRetentionBytes(1))
	}
	if cfg.Correlation != nil {
		if _, err := NormalizeCorrelationConfig(*cfg.Correlation); err != nil {
			return err
		}
	}
	if cfg.MaxBytes < minimum {
		return fmt.Errorf("DNS packet byte limit is below minimum native reservation %d", minimum)
	}
	return nil
}
func dnsPacketDecodeWorkspace(wire []byte) uint64 {
	return 8192 + uint64(len(wire))*32 + uint64(binary.BigEndian.Uint16(wire[6:8]))*(16<<10)
}

func (p *PacketProcessor) addCounter(counter *uint64, n uint64) {
	if n > math.MaxUint64-*counter {
		*counter = math.MaxUint64
		p.stats.CountersSaturated = true
	} else {
		*counter += n
	}
}
func packetProcessorFixedBytes(cfg PacketProcessorConfig) uint64 {
	return dnsPacketNamespaceScratch() + uint64(unsafe.Sizeof(atomic.Int64{})+unsafe.Sizeof(PacketProcessor{})+unsafe.Sizeof(QueryTracker{})+unsafe.Sizeof(Correlator{})) + uint64(len(cfg.Ports))*2
}

func (p *PacketProcessor) fenceRefusedInput(info capture.PacketInfo) {
	if info.Packet == nil || info.Packet.NetworkLayer() == nil {
		return
	}
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	context, valid := p.captureContext(info)
	if !valid || context.namespace == "" {
		return
	}
	p.tracker.mu.Lock()
	defer p.tracker.mu.Unlock()
	if p.tracker.tcp == nil {
		return
	}
	netFlow, tcpFlow := info.Packet.NetworkLayer().NetworkFlow(), tcp.TransportFlow()
	for stream := p.tracker.tcp.head; stream != nil; stream = stream.next {
		if stream.namespace == context.namespace && ((stream.netFlow == netFlow && stream.tcpFlow == tcpFlow) || (stream.netFlow.Reverse() == netFlow && stream.tcpFlow.Reverse() == tcpFlow)) {
			stream.failWithReason("retention_limit")
		}
	}
}
