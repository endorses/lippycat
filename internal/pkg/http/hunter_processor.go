//go:build hunter || tap || all

package http

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// HTTPHunterProcessorConfig supplies the existing capture, stream and reassembly
// limits. FramingBytes is an explicit logical reservation for the native control,
// parser and worker metadata, excluding copied SG bytes charged as they arrive.
// It is not a measurement or promise of physical Go heap use.
type HTTPHunterProcessorConfig struct {
	Buffer       HunterBufferConfig
	Stream       HTTPStreamFactoryConfig
	Reassembly   pipeline.ReassemblyConfig
	FramingBytes int
}

// HTTPLossReporter receives capture/reconstruction failures, excluding ordinary
// completed local-predicate nonmatches.
type HTTPLossReporter interface{ RecordHTTPLoss(string, uint64) }

type HTTPPacketProcessor struct {
	ingress                                  sync.Mutex
	publicationMu                            sync.Mutex
	publicationRunning, publicationRequested bool
	publicationDone                          chan struct{}
	finitePublication                        atomic.Bool
	closed                                   bool
	fixed                                    uint64
	final                                    time.Time
	finalKnown                               bool
	clockSet, offline                        bool
	highWaterKnown                           bool
	highWater                                time.Time
	idleTimeout                              time.Duration
	engine                                   *pipeline.ReassemblyEngine
	factory                                  *hunterHTTPFactory
	store                                    *HunterBufferStore
	ctx                                      context.Context
	cancel                                   context.CancelFunc
	workers                                  sync.WaitGroup
	closeOnce                                sync.Once
	finishOnce                               sync.Once
	filterMu                                 sync.RWMutex
	filter                                   *ContentFilter
	localGeneration                          uint64
	loss                                     HTTPLossReporter
	processed, forwarded, lost               atomic.Uint64
}
type HTTPHunterProcessorStats struct {
	HunterBufferStats
	ProcessedPackets, ForwardedPackets, LostPackets uint64
}

func NewHTTPPacketProcessor(parent context.Context, provider HTTPSelectionProvider, filter *ContentFilter, cfg HTTPHunterProcessorConfig) (*HTTPPacketProcessor, error) {
	if parent == nil {
		return nil, fmt.Errorf("HTTP capture context is required")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	store, err := NewHunterBufferStore(cfg.Buffer, provider)
	if err != nil {
		return nil, err
	}
	store.ordered = true
	fixed := HTTPHunterProcessorFixedReservation(cfg)
	if !store.reserveGlobal(fixed) {
		return nil, fmt.Errorf("HTTP processor workspace reservation refused")
	}
	cfg.Stream.ServerPorts = slices.Clone(cfg.Stream.ServerPorts)
	ctx, cancel := context.WithCancel(parent)
	p := &HTTPPacketProcessor{store: store, ctx: ctx, cancel: cancel, filter: filter, localGeneration: 1, fixed: fixed}
	p.loss, _ = provider.(HTTPLossReporter)
	p.idleTimeout = cfg.Reassembly.IdleTimeout
	if p.idleTimeout <= 0 {
		p.idleTimeout = pipeline.DefaultReassemblyConfig().IdleTimeout
	}
	native := NewHTTPStreamFactory(ctx, nil, cfg.Stream)
	p.factory = &hunterHTTPFactory{processor: p, native: native, framingBytes: cfg.FramingBytes}
	p.engine = pipeline.NewReassemblyEngine(p.factory, cfg.Reassembly)
	p.workers.Add(1)
	go func() {
		defer p.workers.Done()
		if err := p.engine.Run(ctx); err != nil {
			logger.Error("HTTP hunter reassembly stopped", "error", err)
		}
	}()
	return p, nil
}

func (p *HTTPPacketProcessor) SupportedCaptureFilterTypes() []string {
	return []string{"bpf", "ip_address", "http_host", "http_url"}
}

// Policy changes use the strict capture-generation namespace. This processor
// deliberately does not opt into SelectionPolicyContinuity.
func (p *HTTPPacketProcessor) UpdateContentFilter(filter *ContentFilter) {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	p.filterMu.Lock()
	defer p.filterMu.Unlock()
	if p.localGeneration == math.MaxUint64 {
		p.closed = true
		p.cancel()
		return
	}
	p.localGeneration++
	p.filter = filter
}
func (p *HTTPPacketProcessor) GetBufferStats() HTTPHunterProcessorStats {
	return HTTPHunterProcessorStats{HunterBufferStats: p.store.Stats(), ProcessedPackets: p.processed.Load(), ForwardedPackets: p.forwarded.Load(), LostPackets: p.lost.Load()}
}
func (p *HTTPPacketProcessor) recordLoss(reason string, count uint64) {
	p.lost.Add(count)
	if p.loss != nil {
		p.loss.RecordHTTPLoss(reason, count)
	}
}
func (p *HTTPPacketProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	defer p.drainPublication()
	if p.closed || p.ctx.Err() != nil || info.Packet == nil {
		return false
	}
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(info.Packet)
	}
	offline := info.SourcePath != "" || info.Provenance != nil || scope.InputFile() != ""
	if p.clockSet && p.offline != offline {
		p.recordLoss("clock_source", 1)
		return false
	}
	p.clockSet, p.offline = true, offline
	if offline {
		at := info.ObservationTime
		known := info.ObservationTimeKnown
		if !known && info.Provenance == nil && !info.Packet.Metadata().Timestamp.IsZero() {
			at = info.Packet.Metadata().Timestamp
			known = true
		}
		if known {
			if err := p.advanceReplayObservationLocked(at); err != nil {
				p.recordLoss("assembly", 1)
				logger.Error("Expire hunter HTTP replay", "error", err)
				return false
			}
		}
	}
	if info.Packet.NetworkLayer() == nil {
		return false
	}
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok {
		return false
	}
	p.processed.Add(1)
	key, err := httpHunterPacketKey(info, tcp)
	if err != nil {
		p.filterMu.RLock()
		positive := p.filter != nil && p.filter.HasFilters()
		p.filterMu.RUnlock()
		if !positive {
			p.forwardIndependentOriginal(info)
			return false
		}
		p.recordLoss("invalid_scope", 1)
		return false
	}
	p.filterMu.RLock()
	generation, filter := p.localGeneration, p.filter
	p.filterMu.RUnlock()
	// The scope key is length-framed internally. Fixed-width generations cannot
	// alias another scope, remote policy, or local selecting lifetime.
	namespace := []byte("http-capture-v1\x00")
	for _, part := range []string{key.Scope.LocalKey(), key.Prefix.LocalKey()} {
		namespace = binary.BigEndian.AppendUint32(namespace, uint32(len(part)))
		namespace = append(namespace, part...)
	}
	namespace = binary.BigEndian.AppendUint64(namespace, key.PolicyGeneration)
	namespace = binary.BigEndian.AppendUint64(namespace, generation)
	ac := &hunterHTTPContext{namespace: string(namespace), info: info, key: key, localGeneration: generation, filter: filter, replay: offline, retentionTime: p.highWater, retentionKnown: p.highWaterKnown, physicalKnown: !info.Packet.Metadata().Timestamp.IsZero()}
	if observer, ok := p.store.provider.(RequestCompletionObserver); ok && observer.ObservesHTTPRequestCompletions() {
		// Keep the physical scope supplied to ordinary event analysis. The
		// parser's key may group interfaces or fill parser-only file indices.
		facts := scope.Facts()
		if facts.InterfaceName == "" {
			facts.InterfaceName = info.Interface
		}
		if facts.InputFile == "" {
			facts.InputFile = info.SourcePath
		}
		physicalScope, err := observationscope.New(facts)
		if err != nil {
			p.recordLoss("request_completion_scope", 0)
		} else {
			ac.physicalScope = physicalScope
		}
	}
	if md := info.Packet.Metadata(); md != nil {
		ac.captureInfo = md.CaptureInfo
		// Native pages need only immutable capture values and projected HTTP flags.
		// Never retain a caller-owned ancillary slice or its arbitrary referents.
		flags := controlAncillaryFlags(md.AncillaryData)
		ac.flags = hunterHTTPContextFlags(flags)
		ac.captureInfo.AncillaryData = nil
		if flags.partial || flags.filtered {
			ac.ancillary[0] = &ac.flags
		}
	}
	if offline {
		ac.physicalKnown = info.Provenance == nil || !info.Provenance.Context.TimestampMissing
	}
	if offline || ac.physicalScope.Available() {
		index := 0
		if ac.flags.partial || ac.flags.filtered {
			index = 1
		}
		ac.ancillary[index] = ac
	}
	kind := pipeline.SourceLiveCapture
	if offline {
		kind = pipeline.SourcePCAPReplay
	}
	envelope := captureadapter.FromPacketInfo(info, kind)
	if offline {
		envelope.CaptureTime = p.highWater
	}
	if err := p.engine.AssembleWithContext(envelope, ac); err != nil {
		p.recordLoss("assembly", 1)
		logger.Error("Assemble hunter HTTP packet", "error", err)
	}
	// Saved native contexts retain immutable source facts, never the borrowed raw
	// capture allocation. The store owns the only retained original copy.
	ac.info = capture.PacketInfo{}
	if ac.owner != nil {
		ac.owner.releaseObserved()
		ac.owner.drain()
	}
	return false
}

// AdvanceReplayObservation ages native ownership from ordered source progress,
// including records excluded before analysis. It preserves physical packet and
// HTTP observation timestamps and must precede FinishCapture.
func (p *HTTPPacketProcessor) AdvanceReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return errors.New("HTTP capture is closed")
	}
	if p.clockSet && !p.offline {
		p.recordLoss("clock_source", 0)
		return errors.New("HTTP capture cannot mix live and replay clocks")
	}
	p.clockSet, p.offline = true, true
	return p.advanceReplayObservationLocked(at)
}
func (p *HTTPPacketProcessor) advanceReplayObservationLocked(at time.Time) error {
	if !p.highWaterKnown || at.After(p.highWater) {
		p.highWater, p.highWaterKnown = at, true
	}
	// Fence incomplete HTTP authority before native expiry delivers reader EOF.
	p.expireReplayControls(p.highWater.Add(-p.idleTimeout))
	// The native assembler uses a strict-before cutoff; replay expiry is inclusive.
	return p.engine.FlushOlderThan(p.highWater.Add(-p.idleTimeout).Add(time.Nanosecond))
}

// Native controls already form a bounded registry. Select one at a time so
// expiry needs no unaccounted temporary pointer vector and never holds registry
// or connection locks while entering the semantic control owner.
func (p *HTTPPacketProcessor) expireReplayControls(cutoff time.Time) {
	native := p.factory.native.(*httpStreamFactory)
	for {
		var expired *nativeHTTPConnection
		native.admissionMu.Lock()
		for connection := range native.controls {
			owner, ok := connection.observer.(*hunterHTTPConnection)
			if !ok {
				continue
			}
			owner.mu.Lock()
			if owner.replay && !owner.lastRetentionKnown {
				owner.lastRetention, owner.lastRetentionKnown = p.highWater, true
			}
			eligible := owner.replay && owner.lastRetentionKnown && !owner.expiryFenced && !owner.lastRetention.After(cutoff)
			if eligible {
				owner.expiryFenced = true
				expired = connection
			}
			owner.mu.Unlock()
			if expired != nil {
				break
			}
		}
		native.admissionMu.Unlock()
		if expired == nil {
			return
		}
		expired.control.expire()
		owner := expired.observer.(*hunterHTTPConnection)
		if _, err := p.engine.CloseStream(owner.netFlow, owner.transportFlow, owner.namespace); err != nil {
			logger.Error("Close expired HTTP replay stream", "error", err)
		}
	}
}

// FinishCapture closes admission and joins native capture/parser ownership while
// preserving already admitted producer leases. The caller may seal its pending
// producer batch before Close discards any remaining retained evidence.
func (p *HTTPPacketProcessor) FinishCapture() {
	p.finishOnce.Do(func() {
		p.ingress.Lock()
		p.closed = true
		if p.finalKnown && p.clockSet && p.offline {
			if err := p.advanceReplayObservationLocked(p.final); err != nil {
				logger.Error("Advance final HTTP replay observation", "error", err)
			}
		}
		p.ingress.Unlock()
		if err := p.engine.Close(); err != nil {
			logger.Error("Close HTTP hunter reassembly", "error", err)
		}
		// EOF completions can request publication while closing the engine.
		// Join their ordered originals before canceling the native publisher.
		p.DrainFinitePublication(p.ctx)
		p.cancel()
		p.workers.Wait()
		p.store.releaseGlobal(p.fixed)
		p.fixed = 0
	})
}
func (p *HTTPPacketProcessor) Close() {
	p.closeOnce.Do(func() { p.FinishCapture(); p.store.Close() })
}

func httpHunterPacketKey(info capture.PacketInfo, tcp *layers.TCP) (HunterSessionKey, error) {
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(info.Packet)
	}
	stamp := capture.PacketObservationScope(info.Packet)
	if scope.Available() && stamp.Available() && scope != stamp {
		return HunterSessionKey{}, fmt.Errorf("conflicting HTTP source scope")
	}
	facts := scope.Facts()
	if facts.InterfaceName != "" && info.Interface != "" && facts.InterfaceName != info.Interface {
		return HunterSessionKey{}, fmt.Errorf("conflicting HTTP source interface")
	}
	if facts.InputFile != "" && info.SourcePath != "" && facts.InputFile != info.SourcePath {
		return HunterSessionKey{}, fmt.Errorf("conflicting HTTP source file")
	}
	if facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	if facts.InputFile == "" {
		facts.InputFile = info.SourcePath
		if facts.InputFile == "" && info.Provenance != nil {
			facts.InputFile = info.Provenance.SourcePath
		}
	}
	if facts.InputFile != "" && facts.InputFile == info.SourcePath {
		if !facts.FileArgumentIndexKnown {
			facts.FileArgumentIndex = info.SourceIndex
			facts.FileArgumentIndexKnown = true
		}
		if !facts.FileInterfaceIDKnown {
			facts.FileInterfaceID = info.SourceInterfaceID
			facts.FileInterfaceIDKnown = true
		}
	}
	if facts.ObservationDomainKnown {
		facts.InterfaceName = ""
		facts.InterfaceIndex = 0
		facts.InterfaceIndexKnown = false
	}
	projected, err := observationscope.New(facts)
	if err != nil {
		return HunterSessionKey{}, err
	}
	_, indexKnown := projected.InterfaceIndex()
	_, domainKnown := projected.ObservationDomain()
	if !projected.Available() || projected.InterfaceName() == "" && projected.InputFile() == "" && !indexKnown && !domainKnown {
		return HunterSessionKey{}, fmt.Errorf("HTTP source scope unavailable")
	}
	prefix, known := capture.PacketEncapsulationScope(info.Packet)
	if !known || info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != prefix {
		return HunterSessionKey{}, fmt.Errorf("conflicting or unavailable HTTP encapsulation")
	}
	md := info.Packet.Metadata()
	if md == nil || md.Truncated || md.CaptureLength < md.Length {
		return HunterSessionKey{}, fmt.Errorf("incomplete HTTP original")
	}
	// A normalized view can report its own complete length while the physical
	// record has uncaptured bytes. Both records must support message selection.
	if original := info.OriginalRecord(); original != nil {
		physical := original.CaptureInfo()
		if physical.CaptureLength < physical.Length {
			return HunterSessionKey{}, fmt.Errorf("incomplete HTTP original")
		}
	}
	var parent gopacket.Layer
	complete := false
	for _, layer := range info.Packet.Layers() {
		if ip, ok := layer.(*layers.IPv4); ok && (ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0) {
			return HunterSessionKey{}, fmt.Errorf("fragmented HTTP original")
		}
		if layer.LayerType() == layers.LayerTypeIPv6Fragment {
			return HunterSessionKey{}, fmt.Errorf("fragmented HTTP original")
		}
		if layer == tcp {
			complete = parent != nil && len(parent.LayerPayload()) == len(tcp.Contents)+len(tcp.Payload)
			break
		}
		parent = layer
	}
	if !complete {
		return HunterSessionKey{}, fmt.Errorf("incomplete HTTP transport")
	}
	return HunterSessionKey{Scope: projected, Prefix: prefix, Flow: createHTTPSessionID(info.Packet.NetworkLayer().NetworkFlow(), tcp.TransportFlow()), PolicyGeneration: capture.CapturePolicyGeneration(info.Packet)}, nil
}

type hunterHTTPContext struct {
	captureInfo     gopacket.CaptureInfo
	flags           hunterHTTPContextFlags
	ancillary       [2]any
	replay          bool
	retentionTime   time.Time
	retentionKnown  bool
	physicalKnown   bool
	physicalScope   observationscope.Scope
	namespace       string
	info            capture.PacketInfo
	key             HunterSessionKey
	localGeneration uint64
	filter          *ContentFilter
	owner           *hunterHTTPConnection
}

// The assembler ages from the effective source clock. Control reads the
// separately preserved physical time from this private, embedded projection.
func (c *hunterHTTPContext) httpPhysicalCaptureTime() (time.Time, bool) {
	return c.captureInfo.Timestamp, c.physicalKnown
}

// OriginalCaptureTimestamp supplies generation freshness evidence independently
// of the effective timestamp used for native ownership expiry.
func (c *hunterHTTPContext) OriginalCaptureTimestamp() (time.Time, bool) {
	return c.captureInfo.Timestamp, c.physicalKnown
}
func (c *hunterHTTPContext) GetCaptureInfo() gopacket.CaptureInfo {
	ci := c.captureInfo
	n := 0
	if c.flags.partial || c.flags.filtered {
		n++
	}
	if c.replay {
		ci.Timestamp = c.retentionTime
	}
	if c.replay || c.physicalScope.Available() {
		n++
	}
	if n > 0 {
		ci.AncillaryData = c.ancillary[:n]
	}
	return ci
}
func (c *hunterHTTPContext) ReassemblyObservationTime() (time.Time, bool) {
	return c.retentionTime, c.retentionKnown
}
func (c *hunterHTTPContext) ReassemblyNamespace() string            { return c.namespace }
func (c *hunterHTTPContext) HTTPStreamObserver() HTTPStreamObserver { return c.owner }

type hunterHTTPFactory struct {
	processor    *HTTPPacketProcessor
	native       HTTPStreamFactory
	framingBytes int
}

func (f *hunterHTTPFactory) New(net, transport gopacket.Flow, tcp *layers.TCP, input reassembly.AssemblerContext) reassembly.Stream {
	ac, ok := input.(*hunterHTTPContext)
	if !ok {
		return nil
	}
	session := f.processor.store.Open(ac.key)
	if session == nil {
		f.processor.recordLoss("session_limit", 1)
		return nil
	}
	fixed := int(unsafe.Sizeof(hunterHTTPConnection{}))
	if f.framingBytes > math.MaxInt-fixed-len(ac.namespace) {
		f.processor.store.End(session)
		f.processor.recordLoss("metadata_limit", 1)
		return nil
	}
	quota, err := f.processor.store.ReserveMetadata(session, f.framingBytes+fixed+len(ac.namespace))
	if err != nil {
		f.processor.store.End(session)
		f.processor.recordLoss("metadata_limit", 1)
		return nil
	}
	if !f.processor.store.WorkerStart(session) {
		quota.Release()
		f.processor.store.End(session)
		return nil
	}
	g := &hunterHTTPConnection{processor: f.processor, session: session, quota: quota, filter: ac.filter, localGeneration: ac.localGeneration, first: ac, namespace: ac.namespace, netFlow: net, transportFlow: transport, replay: ac.replay, lastRetention: ac.retentionTime, lastRetentionKnown: ac.retentionKnown}
	if observer, ok := f.processor.store.provider.(RequestCompletionObserver); ok && observer.ObservesHTTPRequestCompletions() {
		g.requestObserver = observer
	}
	session.publicationOwner = g
	ac.owner = g
	ac.key = session.Key()
	// Native creation starts reader workers, so reserve its bounded metadata and
	// preserve the first original before invoking it.
	if incoming, err := g.retain(tcp, reassembly.TCPDirClientToServer, ac); err != nil {
		g.failWithIncomingLoss("original_limit", incoming)
		g.EndHTTPStream()
		return nil
	}
	base := f.native.New(net, transport, tcp, ac)
	if base == nil {
		g.fail("worker_limit")
		g.EndHTTPStream()
		return nil
	}
	g.Stream = base
	return g
}
func (f *hunterHTTPFactory) Shutdown() error {
	// ReassemblyEngine has closed every source before this call. Preserve finite
	// EOF drain before cancellation, matching the native replay lifecycle.
	native := f.native.(*httpStreamFactory)
	native.closeAdmission()
	native.streamWorkers.Wait()
	return native.Shutdown()
}

// This projection is embedded in its accounted context; no borrowed box or
// ancillary array survives input admission.
type hunterHTTPContextFlags controlFlags

func (f *hunterHTTPContextFlags) HTTPControlFlags() (bool, bool) { return f.partial, f.filtered }
