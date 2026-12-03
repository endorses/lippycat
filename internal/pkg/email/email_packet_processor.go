//go:build hunter || tap || all

package email

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// EmailPacketProcessor owns raw retention and parser generations for one capture
// lifetime. Transport reconnects do not replace it or multiply its budgets.
type EmailPacketProcessor struct {
	publicationMu      sync.Mutex
	publicationRunning bool
	publicationDone    chan struct{}
	generationsMu      sync.Mutex
	generations        map[MailSessionKey]*hunterMailGeneration
	retireMu           sync.Mutex
	pendingRetire      []*hunterMailGeneration
	wake               chan struct{}
	ctx                context.Context
	cancel             context.CancelFunc
	assembler          *pipeline.ReassemblyEngine
	handler            *EmailHunterHandler
	store              *MailBufferStore
	factory            *hunterMailFactory
	clock              pipeline.Clock
	ingress            sync.Mutex
	closed             bool
	clockSet, offline  bool
	highWater          time.Time
	highWaterKnown     bool
	workers            sync.WaitGroup
	closeOnce          sync.Once
	finishOnce         sync.Once
	finishRequested    atomic.Bool
	finishDone         chan struct{}
	finishErr          error
}

// EmailPacketLossReporter identifies the sink for native mail buffer loss.
func (p *EmailPacketProcessor) EmailPacketLossReporter() EmailLossReporter {
	reporter, _ := p.handler.forwarder.(EmailLossReporter)
	return reporter
}

func NewEmailPacketProcessor(ctx context.Context, forwarder EmailPacketForwarder, filter *ContentFilter, config SMTPStreamFactoryConfig) *EmailPacketProcessor {
	p, err := NewEmailPacketProcessorChecked(ctx, forwarder, filter, config)
	if err != nil {
		logger.Error("Invalid email packet processor configuration", "error", err)
	}
	return p
}
func NewEmailPacketProcessorChecked(ctx context.Context, forwarder EmailPacketForwarder, filter *ContentFilter, config SMTPStreamFactoryConfig) (*EmailPacketProcessor, error) {
	return newEmailPacketProcessor(ctx, forwarder, filter, config, pipeline.DefaultReassemblyConfig().Clock)
}
func newEmailPacketProcessor(parent context.Context, forwarder EmailPacketForwarder, filter *ContentFilter, config SMTPStreamFactoryConfig, clock pipeline.Clock, protocols ...string) (*EmailPacketProcessor, error) {
	if config.MaxGoroutines < 0 || config.MaxBodySize < 0 || config.MaxPendingBytes < 0 || config.CleanupInterval < 0 {
		return nil, fmt.Errorf("negative email processor limit")
	}
	store, err := NewMailBufferStore(config.HunterBuffer)
	if err != nil {
		return nil, fmt.Errorf("configure hunter mail buffers: %w", err)
	}
	if clock == nil {
		return nil, fmt.Errorf("email clock is required")
	}
	clock = pipeline.WithObservationNow(clock, config.LiveObservationNow)
	ctx, cancel := context.WithCancel(parent)
	if reporter, ok := forwarder.(EmailLossReporter); ok {
		store.SetLossHandler(reporter.RecordEmailLoss)
	}
	if config.MaxGoroutines <= 0 {
		config.MaxGoroutines = 1000
	}
	if config.MaxBodySize <= 0 {
		config.MaxBodySize = 64 * 1024
	}
	if config.MaxPendingBytes <= 0 {
		config.MaxPendingBytes = DefaultMaxEmailPendingBytes
	}
	if len(config.ServerPorts) == 0 {
		config.ServerPorts = DefaultSMTPPorts
	}
	p := &EmailPacketProcessor{ctx: ctx, cancel: cancel, store: store, clock: clock, wake: make(chan struct{}, 1), finishDone: make(chan struct{}), generations: make(map[MailSessionKey]*hunterMailGeneration)}
	store.publicationOwner = p
	p.handler = newEmailHunterHandlerWithStore(forwarder, filter, store)
	p.factory = &hunterMailFactory{processor: p, config: config}
	if len(protocols) != 0 && protocols[0] == "pop3" {
		p.factory.pop3 = true
		p.handler.protocol = "POP3"
	}
	p.factory.workers = newEmailWorkerLifecycle(ctx, config.MaxGoroutines, &p.factory.active)
	p.assembler = pipeline.NewReassemblyEngine(p.factory, pipeline.ReassemblyConfig{FlushInterval: 30 * time.Second, IdleTimeout: store.Config().IdleTimeout, Clock: clock})
	p.workers.Add(2)
	go func() {
		defer p.workers.Done()
		if err := p.assembler.Run(ctx); err != nil {
			logger.Error("Email reassembly stopped", "error", err)
		}
	}()
	go p.cleanupRoutine()
	return p, nil
}

// SupportedCaptureFilterTypes reports the concrete completed-message and
// packet-local selectors enforced by the SMTP forwarding path.
func (p *EmailPacketProcessor) SupportedCaptureFilterTypes() []string {
	if !p.PreservesSelectionLifetimes() {
		return []string{"bpf"}
	}
	return []string{"bpf", "ip_address", "email_address", "email_subject"}
}

// PreservesSelectionLifetimes opts the scoped SMTP path into ordinary matcher
// updates only when its forwarder supplies capture-time remote selection proof.
// Legacy standalone consumers make no such promise about remote predicates.
func (p *EmailPacketProcessor) PreservesSelectionLifetimes() bool {
	return p != nil && p.handler != nil && p.handler.selectionProvider != nil
}

func mailPacketKey(info capture.PacketInfo, tcp *layers.TCP) (MailSessionKey, error) {
	scope := info.ObservationScope
	stamp := capture.PacketObservationScope(info.Packet)
	if scope.Available() && stamp.Available() && scope != stamp {
		return MailSessionKey{}, fmt.Errorf("native mail source differs from packet stamp: %w", observationscope.ErrInvalidScope)
	}
	if !scope.Available() {
		scope = stamp
	}
	facts := scope.Facts()
	// Fill each missing supplied fact independently: a partial producer/epoch
	// scope does not erase known PacketInfo interface or file identity.
	if facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	if facts.InputFile == "" && info.SourcePath != "" {
		facts.InputFile = info.SourcePath
	}
	if info.SourcePath != "" && facts.InputFile == info.SourcePath {
		if !facts.FileArgumentIndexKnown {
			facts.FileArgumentIndex = info.SourceIndex
			facts.FileArgumentIndexKnown = true
		}
		if !facts.FileInterfaceIDKnown {
			// The scalar is zero for classic PCAP as well as PCAPNG interface
			// zero. Only explicit native PCAPNG context establishes known zero.
			id, known := info.SourceInterfaceID, info.SourceInterfaceID != 0
			if info.Provenance != nil && info.Provenance.Context.Format == offline.CaptureFormatPCAPNG {
				if known && id != info.Provenance.Context.InterfaceID {
					return MailSessionKey{}, fmt.Errorf("native mail file interface differs from record context: %w", observationscope.ErrInvalidScope)
				}
				id, known = info.Provenance.Context.InterfaceID, true
			}
			facts.FileInterfaceID, facts.FileInterfaceIDKnown = id, known
		}
	}
	// An explicit observation domain groups physical mirror interfaces only.
	// File identity, epoch, producer and encapsulation remain distinct facts.
	if facts.ObservationDomainKnown {
		facts.InterfaceName = ""
		facts.InterfaceIndex = 0
		facts.InterfaceIndexKnown = false
	}
	projected, err := observationscope.New(facts)
	if err != nil {
		return MailSessionKey{}, err
	}
	prefix, err := mailCheckedEncapsulation(info)
	if err != nil {
		return MailSessionKey{}, err
	}
	key := MailSessionKey{Scope: projected, CheckedEncapsulationScope: prefix, Flow: createSessionID(info.Packet.NetworkLayer().NetworkFlow(), tcp.TransportFlow()), PolicyGeneration: capture.CapturePolicyGeneration(info.Packet)}
	encoded := []byte("native-mail-source-v2\x00")
	for _, value := range []string{key.Scope.LocalKey(), key.CheckedEncapsulationScope.LocalKey()} {
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(value)))
		encoded = append(encoded, value...)
	}
	encoded = binary.BigEndian.AppendUint64(encoded, key.PolicyGeneration)
	key.namespace = string(encoded)
	return key, nil
}

type hunterMailContext struct {
	captureInfo         gopacket.CaptureInfo
	namespace           string
	info                capture.PacketInfo
	key                 MailSessionKey
	now                 time.Time
	physicalKnown       bool
	physicalTime        time.Time
	completion          smtpCompletionMark
	completionAncillary [1]any
	pageSession         *MailBufferSession // protected by store.mu
	pageCount           int
}

func (c *hunterMailContext) OriginalCaptureTimestamp() (time.Time, bool) {
	return c.physicalTime, c.physicalKnown
}

func (c *hunterMailContext) ReassemblyNamespace() string          { return c.namespace }
func (c *hunterMailContext) GetCaptureInfo() gopacket.CaptureInfo { return c.captureInfo }

// useSessionKey drops per-packet namespace/source text before a native saved
// page can retain this context. The live session's existing identity reservation
// owns the single immutable key shared by its generation and page contexts.
func (c *hunterMailContext) useSessionKey(session *MailBufferSession) {
	c.key = session.Key()
	c.namespace = c.key.namespace
	c.pageSession = session
}

func newHunterMailContext(info capture.PacketInfo, key MailSessionKey, now time.Time, physicalKnown bool) *hunterMailContext {
	ac := &hunterMailContext{info: info, key: key, now: now, namespace: key.namespace, physicalKnown: physicalKnown, physicalTime: info.Packet.Metadata().Timestamp}
	ac.captureInfo = info.Packet.Metadata().CaptureInfo
	// Saved native pages need scalar capture facts, not another reference to
	// original-record/source stamp backing already owned by the mail store.
	ac.captureInfo.AncillaryData = nil
	return ac
}
func (p *EmailPacketProcessor) ProcessPacket(info capture.PacketInfo) bool {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.finishRequested.Load() {
		return false
	}
	defer p.retirePending()
	packet := info.Packet
	if packet == nil {
		return false
	}
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(packet)
	}
	offline := info.SourcePath != "" || info.Provenance != nil || scope.InputFile() != ""
	if p.clockSet && offline != p.offline {
		p.store.Reject("clock_source", 1)
		return false
	}
	p.clockSet = true
	p.offline = offline
	var now time.Time
	kind := pipeline.SourceLiveCapture
	if offline {
		kind = pipeline.SourcePCAPReplay
		at := info.ObservationTime
		if !info.ObservationTimeKnown {
			at = packet.Metadata().Timestamp
		}
		p.advanceReplayClockLocked(at)
		now = p.highWater
	} else {
		now = p.clock.Now()
	}
	// Expiry precedes admission/refresh and uses the same selected source clock
	// for buffers, failed-generation barriers and native reassembly.
	if err := p.expireAtLocked(now); err != nil {
		logger.Error("Expire email reassembly", "error", err)
		return false
	}
	if packet.NetworkLayer() == nil {
		return false
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		p.admitClippedOriginal(info, now)
		return false
	}
	key, err := mailPacketKey(info, tcp)
	if err != nil {
		p.store.Reject("invalid_scope", 1)
		return false
	}
	physicalKnown := !packet.Metadata().Timestamp.IsZero()
	if offline {
		physicalKnown = info.Provenance == nil || !info.Provenance.Context.TimestampMissing
	}
	if p.rejectFailedGeneration(key, tcp, packet.NetworkLayer().NetworkFlow(), now, packet.Metadata().Timestamp, physicalKnown) {
		return false
	}
	ac := newHunterMailContext(info, key, now, physicalKnown)
	if observer, ok := p.handler.selectionProvider.(SMTPCompletionObserver); ok && observer.ObservesSMTPCompletions() && physicalKnown {
		facts := scope.Facts()
		if facts.InterfaceName == "" {
			facts.InterfaceName = info.Interface
		}
		if facts.InputFile == "" {
			facts.InputFile = info.SourcePath
		}
		if physicalScope, err := observationscope.New(facts); err == nil && physicalScope.Available() {
			ac.completion = smtpCompletionMark{scope: physicalScope, at: ac.physicalTime, replay: offline}
			ac.completionAncillary[0] = &ac.completion
			ac.captureInfo.AncillaryData = ac.completionAncillary[:]
		}
	}
	// This envelope/context is private to native retention. Use the selected
	// source clock for assembler aging; immutable forwarding originals keep the
	// physical packet CaptureInfo and are never rewritten through this sidecar.
	envelope := captureadapter.FromPacketInfo(info, kind)
	if offline {
		envelope.CaptureTime = now
		ac.captureInfo.Timestamp = now
	}
	if err := p.assembler.AssembleWithContext(envelope, ac); err != nil {
		p.store.Reject("assembly", 1)
		logger.Error("Assemble email TCP packet", "error", err)
	}
	// Native saved-page contexts retain only immutable capture facts, not a
	// second unaccounted reference to the full original packet allocation.
	ac.info = capture.PacketInfo{}
	p.retirePending()
	return false
}
func (p *EmailPacketProcessor) cleanupRoutine() {
	defer p.workers.Done()
	ticker := p.clock.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-p.wake:
			p.drainPublication()
			p.ingress.Lock()
			if !p.closed {
				p.retirePending()
			}
			p.ingress.Unlock()
		case <-ticker.C():
			p.ingress.Lock()
			sample := !p.closed
			if sample && p.clockSet {
				var now time.Time
				if p.offline {
					now = p.highWater
				} else {
					now = p.clock.Now()
				}
				p.expireBarriers(now)
				p.store.Expire(now)
				p.retirePending()
			}
			p.ingress.Unlock()
			if sample {
				p.logBufferStats("periodic")
			}
		}
	}
}

// AdvanceReplayObservation advances ordered replay progress, including records
// excluded before packet analysis. It does not create capture or message evidence
// and must run before FinishCapture seals admission. Authorization leases remain
// owned by the independent capture policy boundary.
func (p *EmailPacketProcessor) AdvanceReplayObservation(at time.Time) error {
	p.ingress.Lock()
	defer p.ingress.Unlock()
	if p.closed || p.finishRequested.Load() {
		return errors.New("email capture is closed")
	}
	if p.clockSet && !p.offline {
		p.store.Reject("clock_source", 0)
		return errors.New("email capture cannot mix live and replay clocks")
	}
	p.clockSet, p.offline = true, true
	p.advanceReplayClockLocked(at)
	return p.expireAtLocked(p.highWater)
}
func (p *EmailPacketProcessor) advanceReplayClockLocked(at time.Time) {
	if !p.highWaterKnown || at.After(p.highWater) {
		p.highWater, p.highWaterKnown = at, true
	}
}
func (p *EmailPacketProcessor) expireAtLocked(now time.Time) error {
	p.expireBarriers(now)
	p.store.Expire(now)
	p.retirePending()
	if p.offline {
		// Native expiry is strict-before; the store owns an inclusive deadline.
		if err := p.assembler.FlushOlderThan(now.Add(-p.store.Config().IdleTimeout).Add(time.Nanosecond)); err != nil {
			return fmt.Errorf("expire email TCP streams: %w", err)
		}
	}
	return nil
}

func (p *EmailPacketProcessor) UpdateContentFilter(filter *ContentFilter) {
	p.handler.UpdateContentFilter(filter)
}
func (p *EmailPacketProcessor) GetHandler() *EmailHunterHandler     { return p.handler }
func (p *EmailPacketProcessor) GetBufferStats() EmailTCPBufferStats { return p.store.Stats() }

// FinishCapture closes native input and joins EOF parser output before the
// forwarding producer is sealed. A caller deadline cancels parsing and returns
// promptly; the owned finish continues holding all claims until callbacks join.
// Final Close must still be called to release the finished capture's store.
func (p *EmailPacketProcessor) FinishCapture(ctx context.Context) error {
	stop := context.AfterFunc(ctx, p.cancel)
	defer stop()
	p.finishRequested.Store(true)
	p.finishOnce.Do(func() {
		go func() {
			defer close(p.finishDone)
			p.ingress.Lock()
			p.closed = true
			p.ingress.Unlock()
			p.finishErr = p.assembler.Close()
			p.releaseJoinedGenerations()
			p.joinPublication()
			p.cancel()
			p.workers.Wait()
		}()
	})
	select {
	case <-p.finishDone:
		return errors.Join(p.finishErr, ctx.Err())
	case <-ctx.Done():
		p.cancel()
		return ctx.Err()
	}
}

func (p *EmailPacketProcessor) Close() {
	p.closeOnce.Do(func() {
		// Close remains the aborting compatibility operation. Finite normal EOF
		// calls FinishCapture first while accepted parser output is still valid.
		p.cancel()
		if err := p.FinishCapture(context.Background()); err != nil {
			logger.Error("Close email reassembly", "error", err)
		}
		p.generationsMu.Lock()
		remaining := p.generations
		p.generations = make(map[MailSessionKey]*hunterMailGeneration)
		p.generationsMu.Unlock()
		for _, g := range remaining {
			g.releaseLifetime()
		}
		p.store.Clear()
		p.retireMu.Lock()
		p.pendingRetire = nil
		p.retireMu.Unlock()
		p.logBufferStats("shutdown")
	})
}

type hunterMailFactory struct {
	pop3          bool
	protocolPorts map[uint16]string
	processor     *EmailPacketProcessor
	config        SMTPStreamFactoryConfig
	workers       *emailWorkerLifecycle
	active        int64
}
type hunterMailGeneration struct {
	parserWorkers                           int
	lifetime, barrier                       bool
	last                                    time.Time
	synKnown, firstKnown, ackKnown, hasData [2]bool
	synSeq, firstSeq, ackSeq                [2]uint32
	created                                 [2]time.Time
	createdKnown                            [2]bool
	network, transport                      gopacket.Flow
	namespace                               string
	*capture.TCPStreamConnection
	processor       *EmailPacketProcessor
	session         *MailBufferSession
	smtp            *smtpSession
	pop3            *hunterPOP3Control
	protocol        string
	first           *hunterMailContext
	mu              sync.Mutex
	publication     sync.Mutex
	ended           bool
	sharedOriginals bool
	cancel          context.CancelFunc
}

func (f *hunterMailFactory) New(_ gopacket.Flow, _ gopacket.Flow, _ *layers.TCP, input reassembly.AssemblerContext) reassembly.Stream {
	ac, ok := input.(*hunterMailContext)
	if !ok {
		return nil
	}
	protocol := ""
	if f.protocolPorts != nil {
		tcp, ok := ac.info.Packet.TransportLayer().(*layers.TCP)
		if !ok {
			return nil
		}
		source, destination := f.protocolPorts[uint16(tcp.SrcPort)], f.protocolPorts[uint16(tcp.DstPort)]
		if source != "" && destination != "" && source != destination {
			return nil
		}
		protocol = destination
		if protocol == "" {
			protocol = source
		}
		if protocol == "" {
			return nil
		}
	}
	if protocol == "imap" {
		return f.newIMAP(ac)
	}
	if f.pop3 || protocol == "pop3" {
		return f.newPOP3(ac)
	}
	p := f.processor
	session := p.store.Open(ac.key, ac.now)
	if session == nil {
		p.store.Reject("session_limit", 1)
		return nil
	}
	ac.useSessionKey(session)
	if !p.store.Buffer(session, ac.info, ac.now) {
		p.store.End(session)
		return nil
	}
	if !p.store.WorkerStart(session) {
		p.store.End(session)
		return nil
	}
	ctx, cancel := context.WithCancel(p.ctx)
	generation := &hunterMailGeneration{processor: p, session: session, first: ac, cancel: cancel, namespace: ac.namespace, lifetime: true, last: ac.now}
	generation.smtp = newSMTPSession(f.config.MaxPendingBytes)
	if observer, ok := p.handler.selectionProvider.(SMTPCompletionObserver); ok && observer.ObservesSMTPCompletions() {
		generation.smtp.recordCompletion = true
	}
	metadata := p.store.ReserveMetadata(session, 0)
	if metadata == nil || !generation.smtp.enableOwnership(metadata) {
		if metadata != nil {
			metadata.Release()
		}
		cancel()
		p.store.Abort(session, "ownership_limit")
		p.store.End(session)
		generation.releaseLifetime()
		return nil
	}
	network := ac.info.Packet.NetworkLayer().NetworkFlow()
	transport := ac.info.Packet.TransportLayer().(*layers.TCP).TransportFlow()
	firstIsServer := false
	for _, port := range f.config.ServerPorts {
		firstIsServer = firstIsServer || port == emailSourcePort(transport)
	}
	generation.smtp.clientDir = reassembly.TCPDirClientToServer
	if firstIsServer {
		generation.smtp.clientDir = reassembly.TCPDirServerToClient
	}
	generation.network, generation.transport = network, transport
	_, grouped := p.handler.selectionProvider.(MailGroupedSelectionProvider)
	_, budgeted := p.handler.selectionProvider.(MailGroupedSelectionBudgetProvider)
	if grouped && budgeted {
		if err := p.store.enableGraph(session); err != nil {
			generation.smtp.releaseOwnership()
			cancel()
			p.store.Abort(session, "ownership_limit")
			p.store.End(session)
			generation.releaseLifetime()
			return nil
		}
		generation.sharedOriginals = true
	}
	var stream reassembly.Stream
	stream = f.workers.connectionWithRetention(func(reader *capture.TCPStreamReader, dir reassembly.TCPFlowDirection) func() {
		admitted := p.store.WorkerStart(session)
		if admitted {
			generation.mu.Lock()
			generation.parserWorkers++
			generation.mu.Unlock()
		}
		net, ports := emailDirectionalFlows(network, transport, dir)
		server := false
		for _, port := range f.config.ServerPorts {
			if port == emailSourcePort(ports) {
				server = true
				break
			}
		}
		var parser *SMTPStream
		if admitted {
			quota := p.store.ReserveMetadata(session, 0)
			if retained := newSMTPParserRetention(quota); retained != nil {
				facade := &smtpStreamFactory{handler: &hunterMailCompletionHandler{generation: generation}, captureBody: f.config.CaptureBody, maxBodySize: f.config.MaxBodySize, maxPendingBytes: f.config.MaxPendingBytes, parserRetentionRequired: true}
				// Native callbacks use the already-owned exact session generation;
				// they never consume the legacy formatted tuple identifier.
				parser = createSMTPStream(reader, ctx, facade, net, ports.Reverse(), server, "")
				parser.retention, parser.session = retained, generation.smtp
			}
		}
		return func() {
			if !admitted {
				return
			}
			result := smtpRunCanceled
			defer func() {
				generation.mu.Lock()
				generation.parserWorkers--
				done := generation.parserWorkers == 0 && generation.ended
				generation.mu.Unlock()
				if generation.sharedOriginals && done {
					generation.publication.Lock()
					generation.finishOriginalGraph(ctx.Err() == nil && (result == smtpRunEOF || result == smtpRunOpaque))
					generation.publication.Unlock()
				}
				p.store.WorkerDone(session)
				if done {
					generation.smtp.releaseOwnership()
				}
				if done {
					cancel()
				}
			}()
			if parser == nil {
				p.store.Abort(session, "metadata_limit")
				return
			}
			result = parser.run()
			if result != smtpRunEOF && result != smtpRunOpaque {
				return
			}
			generation.mu.Lock()
			ended := generation.ended
			generation.mu.Unlock()
			if ended && ctx.Err() == nil {
				// FINs and unrecognized trailing lines may arrive after the last
				// parsed-line callback. Drain legitimate EOF while this worker
				// still pins metadata and can reserve an immutable ownership view.
				generation.publication.Lock()
				generation.forwardIndependentPrefix()
				generation.publication.Unlock()
			}
			if !ended && ctx.Err() == nil {
				p.store.Abort(session, "parser_end")
			}
		}
	}, func(reassembly.TCPFlowDirection) capture.TCPReaderRetention {
		quota := p.store.ReserveMetadata(session, 0)
		if quota == nil {
			return nil
		}
		return quota
	}, func(reason string) {
		p.store.Abort(session, reason)
	})
	if stream == nil {
		cancel()
		generation.smtp.releaseOwnership()
		p.store.closeGraph(session)
		p.store.Abort(session, "worker_limit")
		p.store.End(session)
		generation.releaseLifetime()
		return nil
	}
	generation.TCPStreamConnection = stream.(*capture.TCPStreamConnection)
	p.generationsMu.Lock()
	p.generations[ac.key] = generation
	p.generationsMu.Unlock()
	p.store.SetAbortHandler(session, func(reason string) {
		generation.mu.Lock()
		generation.barrier = !generation.ended && reason != "session_expired" && reason != "store_closed"
		generation.mu.Unlock()
		generation.smtp.fail()
		generation.TCPStreamConnection.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		cancel()
		p.retireMu.Lock()
		p.pendingRetire = append(p.pendingRetire, generation)
		p.retireMu.Unlock()
		select {
		case p.wake <- struct{}{}:
		default:
		}
	})
	return generation
}

func (f *hunterMailFactory) Shutdown() error {
	if f.processor.finishRequested.Load() && f.processor.ctx.Err() == nil {
		// ReassemblyEngine has delivered real EOF to every stream. Preserve
		// admitted parser/forwarding callbacks before revoking their contexts.
		f.workers.drain()
		f.processor.releaseJoinedGenerations()
		f.processor.joinPublication()
	}
	f.workers.shutdown(func() { f.processor.cancel() })
	return nil
}
func (g *hunterMailGeneration) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, next reassembly.Sequence, start *bool, context reassembly.AssemblerContext) bool {
	ac, ok := context.(*hunterMailContext)
	if !ok || ac.key != g.session.Key() {
		g.processor.store.Reject("namespace_collision", 1)
		return false
	}
	ac.useSessionKey(g.session)
	first := ac == g.first
	if first {
		g.first = nil
	}
	if !first && !g.processor.store.Buffer(g.session, ac.info, ac.now) {
		return false
	}
	accepted := true
	if g.pop3 != nil {
		*start = true
	} else {
		accepted = g.TCPStreamConnection.Accept(tcp, ci, dir, next, start, context)
	}
	if accepted {
		g.mu.Lock()
		index := 0
		if dir == reassembly.TCPDirServerToClient {
			index = 1
		}
		if !g.firstKnown[index] {
			g.firstKnown[index] = true
			g.firstSeq[index] = tcp.Seq
			if tcp.SYN {
				g.firstSeq[index]++
			}
			// Fresh-generation authority uses original physical capture time,
			// independently of the assembler's effective retention timestamp.
			g.created[index] = ac.info.Packet.Metadata().Timestamp
			g.createdKnown[index] = ac.physicalKnown
		}
		if tcp.SYN && !g.synKnown[index] {
			g.synKnown[index] = true
			g.synSeq[index] = tcp.Seq
		}
		if tcp.ACK {
			g.ackKnown[index] = true
			g.ackSeq[index] = tcp.Ack
		}
		if len(tcp.Payload) > 0 {
			g.hasData[index] = true
		}
		if ac.now.After(g.last) {
			g.last = ac.now
		}
		g.mu.Unlock()
		if g.sharedOriginals {
			// Duplicate payloads and pure TCP headers may never produce an SG.
			// Register their raw observation before native delivery can trim them.
			if err := g.syncOriginalGraph(); err != nil {
				g.graphFailure(err)
				return false
			}
		}
	}
	return accepted
}

// Native strict preflight checks reader and graph owners before Accept. Graph
// raw originals remain comparable after the parser released its directional
// input, including a raw lease blocked in an already admitted external call.
func (g *hunterMailGeneration) CompareRetainedOverlap(dir reassembly.TCPFlowDirection, seq reassembly.Sequence, incoming []byte) int {
	differing := 0
	if g.TCPStreamConnection != nil {
		differing = g.TCPStreamConnection.CompareRetainedOverlap(dir, seq, incoming)
	}
	if differing != 0 || !g.sharedOriginals {
		return differing
	}
	role := 0
	if dir != g.smtp.clientDir {
		role = 1
	}
	if g.pop3 != nil {
		c := g.pop3
		c.mu.Lock()
		if c.evidence != nil && !c.closed && !c.failed.Load() {
			differing = c.evidence.compare(role, seq, incoming)
		}
		if differing != 0 {
			c.failed.Store(true)
		}
		c.mu.Unlock()
		if differing != 0 {
			return differing
		}
	}
	differing = int(g.processor.store.compareGraphRetainedOverlap(g.session, role, uint32(seq), incoming))
	if differing != 0 && g.pop3 != nil {
		g.pop3.failed.Store(true)
	}
	if differing != 0 && g.TCPStreamConnection != nil {
		g.TCPStreamConnection.FenceRetainedInterpretation()
	}
	return differing
}

func (g *hunterMailGeneration) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if g.pop3 != nil {
		if err := g.pop3.observe(sg); err != nil {
			g.processor.store.Abort(g.session, "pop3_framing")
		}
		return
	}
	if !g.smtp.observe(sg) {
		g.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		return
	}
	if g.sharedOriginals {
		if err := g.syncOriginalGraph(); err != nil {
			g.graphFailure(err)
			return
		}
	}
	g.TCPStreamConnection.ReassembledSG(sg, ac)
}
func (g *hunterMailGeneration) ReassemblyDiscontinuity(d reassembly.Discontinuity) {
	g.smtp.fail()
	// Native preflight rejects a conflicting segment before Accept can retain
	// its original. Gaps and queue faults have already passed raw admission.
	if d.Reason == reassembly.ConflictingOverlap {
		g.processor.store.AbortWithIncoming(g.session, "integrity", 1)
	} else {
		g.processor.store.Abort(g.session, "integrity")
	}
}
func (g *hunterMailGeneration) ReassemblyComplete(context reassembly.AssemblerContext) bool {
	if g.pop3 != nil {
		return g.pop3.complete()
	}
	g.smtp.end()
	g.mu.Lock()
	g.ended = true
	idle := g.parserWorkers == 0
	g.mu.Unlock()
	result := g.TCPStreamConnection.ReassemblyComplete(context)
	if idle {
		if g.sharedOriginals {
			g.processor.store.closeGraph(g.session)
		}
		g.smtp.releaseOwnership()
		g.cancel()
	}
	g.processor.store.End(g.session)
	p := g.processor
	g.mu.Lock()
	barrier := g.barrier
	g.mu.Unlock()
	if !barrier {
		g.releaseLifetime()
		p.generationsMu.Lock()
		if p.generations[g.session.Key()] == g {
			delete(p.generations, g.session.Key())
		}
		p.generationsMu.Unlock()
	}
	return result
}

// retirePending runs only after native callbacks return, under ingress. Hooks
// cannot reenter the assembler; a bounded generation keeps its slot until native
// retirement and all parser/forwarding owners have acknowledged completion.
func (p *EmailPacketProcessor) retirePending() {
	p.retireMu.Lock()
	pending := p.pendingRetire
	p.pendingRetire = nil
	p.retireMu.Unlock()
	for _, g := range pending {
		p.generationsMu.Lock()
		current := p.generations[g.session.Key()] == g
		p.generationsMu.Unlock()
		if !current {
			continue
		}
		if _, err := p.assembler.CloseStream(g.network, g.transport, g.namespace); err != nil {
			logger.Error("Retire email TCP generation", "error", err)
		}
	}
}

func (g *hunterMailGeneration) releaseLifetime() {
	g.mu.Lock()
	held := g.lifetime
	g.lifetime = false
	g.mu.Unlock()
	if held {
		g.processor.store.WorkerDone(g.session)
	}
}
func (p *EmailPacketProcessor) expireBarriers(now time.Time) {
	var expired []*hunterMailGeneration
	p.generationsMu.Lock()
	for _, g := range p.generations {
		g.mu.Lock()
		expire := g.barrier && !now.Before(g.last.Add(p.store.Config().IdleTimeout))
		g.mu.Unlock()
		if expire {
			expired = append(expired, g)
		}
	}
	p.generationsMu.Unlock()
	for _, g := range expired {
		if _, err := p.assembler.CloseStream(g.network, g.transport, g.namespace); err != nil {
			logger.Error("Expire failed email generation", "error", err)
		}
		p.generationsMu.Lock()
		if p.generations[g.session.Key()] == g {
			delete(p.generations, g.session.Key())
		}
		p.generationsMu.Unlock()
		g.releaseLifetime()
	}
}
func (p *EmailPacketProcessor) rejectFailedGeneration(key MailSessionKey, tcp *layers.TCP, network gopacket.Flow, now, at time.Time, atKnown bool) bool {
	p.generationsMu.Lock()
	g := p.generations[key]
	if g == nil {
		p.generationsMu.Unlock()
		return false
	}
	g.mu.Lock()
	blocked := g.barrier
	fresh := false
	if blocked && tcp.SYN && !tcp.ACK {
		dir := 0
		if network != g.network || tcp.TransportFlow() != g.transport {
			dir = 1
		}
		reverse := 1 - dir
		switch {
		case g.synKnown[dir]:
			fresh = tcp.Seq != g.synSeq[dir]
		case g.firstKnown[dir]:
			fresh = tcp.Seq+1 != g.firstSeq[dir]
		case g.ackKnown[reverse] && tcp.Seq+1 == g.ackSeq[reverse]:
		case !g.hasData[reverse] && !g.ackKnown[reverse]:
		default:
			// Zero is a valid native capture time. Only genuinely unavailable
			// physical evidence keeps the legacy permissive fallback.
			fresh = !atKnown || !g.createdKnown[reverse] || !at.Before(g.created[reverse])
		}
	}
	g.mu.Unlock()
	teardown := blocked && (tcp.RST || tcp.FIN)
	p.generationsMu.Unlock()
	if fresh || teardown {
		if _, err := p.assembler.CloseStream(g.network, g.transport, g.namespace); err != nil {
			logger.Error("Retire failed email generation", "error", err)
		}
		p.generationsMu.Lock()
		if p.generations[key] == g {
			delete(p.generations, key)
		}
		p.generationsMu.Unlock()
		g.releaseLifetime()
		if fresh {
			return false
		}
	}
	if blocked {
		p.store.Reject("failed_generation", 1)
	}
	return blocked
}

// The assembler and parser workers have joined. Failed-generation barriers no
// longer protect a live tuple and must not pin EOF ownership past completion.
func (p *EmailPacketProcessor) releaseJoinedGenerations() {
	for {
		p.generationsMu.Lock()
		var owner *hunterMailGeneration
		for key, g := range p.generations {
			owner = g
			delete(p.generations, key)
			break
		}
		p.generationsMu.Unlock()
		if owner == nil {
			return
		}
		owner.releaseLifetime()
	}
}
