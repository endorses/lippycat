//go:build hunter || all

package http

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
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
	ingress                    sync.Mutex
	closed                     bool
	engine                     *pipeline.ReassemblyEngine
	factory                    *hunterHTTPFactory
	store                      *HunterBufferStore
	ctx                        context.Context
	cancel                     context.CancelFunc
	workers                    sync.WaitGroup
	closeOnce                  sync.Once
	finishOnce                 sync.Once
	filterMu                   sync.RWMutex
	filter                     *ContentFilter
	localGeneration            uint64
	loss                       HTTPLossReporter
	processed, forwarded, lost atomic.Uint64
}
type HTTPHunterProcessorStats struct {
	HunterBufferStats
	ProcessedPackets, ForwardedPackets, LostPackets uint64
}

func NewHTTPPacketProcessor(parent context.Context, provider HTTPSelectionProvider, filter *ContentFilter, cfg HTTPHunterProcessorConfig) (*HTTPPacketProcessor, error) {
	if parent == nil || cfg.FramingBytes <= 0 || cfg.Stream.MaxGoroutines <= 0 || cfg.Stream.MaxHeaderBytes <= 0 || cfg.Stream.MaxBodySize < 0 || cfg.Stream.CleanupInterval < 0 || cfg.Stream.CaptureBody && (cfg.Stream.MaxBodySize == 0 || cfg.Stream.MaxBodySize > cfg.Buffer.MaxBodySize) {
		return nil, fmt.Errorf("invalid HTTP hunter processor configuration")
	}
	store, err := NewHunterBufferStore(cfg.Buffer, provider)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	p := &HTTPPacketProcessor{store: store, ctx: ctx, cancel: cancel, filter: filter, localGeneration: 1}
	p.loss, _ = provider.(HTTPLossReporter)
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
	if count == 0 {
		return
	}
	p.lost.Add(count)
	if p.loss != nil {
		p.loss.RecordHTTPLoss(reason, count)
	}
}
func (p *HTTPPacketProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.ctx.Err() != nil || info.Packet == nil || info.Packet.NetworkLayer() == nil {
		return false
	}
	tcp, ok := info.Packet.TransportLayer().(*layers.TCP)
	if !ok {
		return false
	}
	p.processed.Add(1)
	key, err := httpHunterPacketKey(info, tcp)
	if err != nil {
		p.recordLoss("invalid_scope", 1)
		return false
	}
	p.filterMu.RLock()
	generation, filter := p.localGeneration, p.filter
	p.filterMu.RUnlock()
	// The scope key is length-framed internally. Fixed-width generations cannot
	// alias another scope, remote policy, or local selecting lifetime.
	namespace := binary.BigEndian.AppendUint64([]byte(key.Scope.LocalKey()), key.PolicyGeneration)
	namespace = binary.BigEndian.AppendUint64(namespace, generation)
	ac := &hunterHTTPContext{namespace: string(namespace), info: info, key: key, localGeneration: generation, filter: filter}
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
	kind := pipeline.SourceLiveCapture
	if info.SourcePath != "" || info.Provenance != nil || key.Scope.InputFile() != "" {
		kind = pipeline.SourcePCAPReplay
	}
	if err := p.engine.AssembleWithContext(captureadapter.FromPacketInfo(info, kind), ac); err != nil {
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

// FinishCapture closes admission and joins native capture/parser ownership while
// preserving already admitted producer leases. The caller may seal its pending
// producer batch before Close discards any remaining retained evidence.
func (p *HTTPPacketProcessor) FinishCapture() {
	p.finishOnce.Do(func() {
		p.ingress.Lock()
		p.closed = true
		p.ingress.Unlock()
		if err := p.engine.Close(); err != nil {
			logger.Error("Close HTTP hunter reassembly", "error", err)
		}
		p.cancel()
		p.workers.Wait()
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
	facts := scope.Facts()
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
	return HunterSessionKey{Scope: projected, Flow: createHTTPSessionID(info.Packet.NetworkLayer().NetworkFlow(), tcp.TransportFlow()), PolicyGeneration: capture.CapturePolicyGeneration(info.Packet)}, nil
}

type hunterHTTPContext struct {
	captureInfo     gopacket.CaptureInfo
	flags           hunterHTTPContextFlags
	ancillary       [1]any
	namespace       string
	info            capture.PacketInfo
	key             HunterSessionKey
	localGeneration uint64
	filter          *ContentFilter
	owner           *hunterHTTPConnection
}

func (c *hunterHTTPContext) GetCaptureInfo() gopacket.CaptureInfo {
	ci := c.captureInfo
	if c.flags.partial || c.flags.filtered {
		ci.AncillaryData = c.ancillary[:]
	}
	return ci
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
	g := &hunterHTTPConnection{processor: f.processor, session: session, quota: quota, filter: ac.filter, localGeneration: ac.localGeneration, first: ac, namespace: ac.namespace}
	ac.owner = g
	ac.key = session.Key()
	// Native creation starts reader workers, so reserve its bounded metadata and
	// preserve the first original before invoking it.
	if err := g.retain(tcp, reassembly.TCPDirClientToServer, ac); err != nil {
		g.fail("original_limit")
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
