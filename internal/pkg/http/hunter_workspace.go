//go:build hunter || tap || all

package http

import (
	"fmt"
	"math"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// HTTPHunterProcessorFixedReservation derives namespace workspace from existing
// scope representability, and native descriptors from configured shard bounds.
// It is a logical reservation within Buffer.MaxBytes, never an RSS target.
func HTTPHunterProcessorFixedReservation(cfg HTTPHunterProcessorConfig) uint64 {
	text := 5*observationscope.MaxIdentifierBytes + 2*observationscope.MaxEncapsulationBytes + 256
	scratch := uint64(text)*8 + 2*uint64(unsafe.Sizeof(observationscope.Facts{})) + 2*uint64(observationscope.MaxEncapsulationLayers)*uint64(unsafe.Sizeof(observationscope.Layer{})) + uint64(unsafe.Sizeof(hunterHTTPContext{}))
	shards := cfg.Reassembly.ShardCount
	if shards <= 0 {
		shards = 1
	}
	pages := cfg.Reassembly.MaxBufferedPagesTotal
	if pages <= 0 {
		pages = pipeline.DefaultReassemblyConfig().MaxBufferedPagesTotal
	}
	shards = min(shards, pages)
	base := scratch + uint64(unsafe.Sizeof(HTTPPacketProcessor{})+unsafe.Sizeof(HunterBufferStore{})+unsafe.Sizeof(hunterHTTPFactory{})+unsafe.Sizeof(httpStreamFactory{})+unsafe.Sizeof(pipeline.ReassemblyEngine{}))
	per := uint64(unsafe.Sizeof(capture.TCPAssembler{}) + unsafe.Sizeof(reassembly.Assembler{}) + unsafe.Sizeof(reassembly.StreamPool{}) + unsafe.Sizeof(uintptr(0)))
	if uint64(shards) > (math.MaxUint64-base)/per {
		return math.MaxUint64
	}
	base += uint64(shards) * per
	if uint64(len(cfg.Stream.ServerPorts)) > (math.MaxUint64-base)/32 {
		return math.MaxUint64
	}
	return base + uint64(len(cfg.Stream.ServerPorts))*32
}

// Validate is pure so commands reject impossible framing/retention combinations
// before capture, debug servers, storage, or parser workers are opened.
func (cfg HTTPHunterProcessorConfig) Validate() error {
	if cfg.FramingBytes <= 0 || cfg.Stream.MaxGoroutines <= 0 || cfg.Stream.MaxHeaderBytes <= 0 || cfg.Stream.MaxBodySize < 0 || cfg.Stream.CleanupInterval < 0 || cfg.Stream.CaptureBody && (cfg.Stream.MaxBodySize == 0 || cfg.Stream.MaxBodySize > cfg.Buffer.MaxBodySize) || cfg.Buffer.MaxBytes == 0 || cfg.Buffer.MaxPackets <= 0 || cfg.Buffer.MaxSessions <= 0 || cfg.Buffer.MaxContentBytes <= 0 || cfg.Buffer.MaxBodySize < 0 {
		return fmt.Errorf("invalid HTTP hunter processor configuration")
	}
	framing, err := HunterFramingReservation(cfg.Stream)
	if err != nil {
		return err
	}
	if cfg.FramingBytes < framing {
		return fmt.Errorf("HTTP framing reservation below configured parser requirement %d", framing)
	}
	fixed := HTTPHunterProcessorFixedReservation(cfg)
	if fixed > math.MaxUint64-uint64(cfg.FramingBytes) || cfg.Buffer.MaxBytes <= fixed+uint64(cfg.FramingBytes) {
		return fmt.Errorf("HTTP byte allowance must exceed fixed workspace and framing reservation %d", fixed+uint64(cfg.FramingBytes))
	}
	return nil
}

func (f *hunterHTTPFactory) PageRetention() reassembly.PageRetention { return f.processor }
func (p *HTTPPacketProcessor) ReservePages(count int, ac reassembly.AssemblerContext) bool {
	size := reassembly.PageRetentionBytes(count)
	if count < 0 || size < 0 {
		return false
	}
	per := uint64(0)
	if c, ok := ac.(*hunterHTTPContext); ok {
		per = uint64(unsafe.Sizeof(hunterHTTPContext{})) + uint64(len(c.namespace)+c.key.Scope.RetainedTextBytes()+c.key.Prefix.RetainedTextBytes()+c.physicalScope.RetainedTextBytes())
	}
	if count > 0 && per > (math.MaxUint64-uint64(size))/uint64(count) {
		return false
	}
	return p.store.reserveGlobal(uint64(size) + uint64(count)*per)
}
func (p *HTTPPacketProcessor) ReleasePages(count int, ac reassembly.AssemblerContext) {
	size := reassembly.PageRetentionBytes(count)
	if count < 0 || size < 0 {
		panic("invalid HTTP native page release")
	}
	per := uint64(0)
	if c, ok := ac.(*hunterHTTPContext); ok {
		per = uint64(unsafe.Sizeof(hunterHTTPContext{})) + uint64(len(c.namespace)+c.key.Scope.RetainedTextBytes()+c.key.Prefix.RetainedTextBytes()+c.physicalScope.RetainedTextBytes())
	}
	p.store.releaseGlobal(uint64(size) + uint64(count)*per)
}

// RecordFinalReplayObservation stores reader progress until ordered ingress has
// joined. FinishCapture applies it before native EOF can expose queued tails.
func (p *HTTPPacketProcessor) RecordFinalReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return fmt.Errorf("HTTP capture is closed")
	}
	if !p.finalKnown || at.After(p.final) {
		p.final, p.finalKnown = at, true
	}
	return nil
}

func (p *HTTPPacketProcessor) forwardIndependentOriginal(info capture.PacketInfo) {
	p.filterMu.RLock()
	generation := p.localGeneration
	p.filterMu.RUnlock()
	session := p.store.Open(HunterSessionKey{Flow: "original-local"})
	if session == nil {
		p.recordLoss("session_limit", 1)
		return
	}
	quota, err := p.store.ReserveMetadata(session, int(unsafe.Sizeof(hunterHTTPConnection{})))
	if err != nil {
		p.store.End(session)
		p.recordLoss("metadata_limit", 1)
		return
	}
	g := &hunterHTTPConnection{processor: p, session: session, localGeneration: generation, quota: quota}
	p.store.mu.Lock()
	session.publicationOwner, session.independentOnly = g, true
	p.store.mu.Unlock()
	defer g.EndHTTPStream()
	if _, err := p.store.Buffer(session, info); err != nil {
		p.recordLoss("original_limit", 1)
		return
	}
	p.drainPublication()
}
