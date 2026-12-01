//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/fileanalysis"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// monitorEventMode follows negotiated forwarding when an upstream exists, and
// the configured mode for standalone nodes.
func (p *Processor) monitorEventMode() bool {
	if p.upstreamManager != nil {
		return p.upstreamManager.ForwardingEvents()
	}
	return p.config.UpstreamForwardMode == "events"
}

func (p *Processor) wantsEventAnalysis() bool {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	return p.wantsEventAnalysisLocked()
}

func (p *Processor) wantsEventAnalysisLocked() bool {
	if p.eventAnalysisClosed {
		return false
	}
	if p.canonicalDNSOwner() || p.localEventAnalysis || (p.eventAnalysisSubscribers > 0 && p.monitorEventMode()) {
		return true
	}
	if p.upstreamManager != nil {
		return p.upstreamManager.ForwardingEvents()
	}
	return p.config.UpstreamAddr != "" && p.config.UpstreamForwardMode == "events"
}

func (p *Processor) initializeEventAnalysis() error {
	p.eventAnalysisMu.Lock()
	defer p.eventAnalysisMu.Unlock()
	return p.initializeEventAnalysisLocked()
}

func (p *Processor) initializeEventAnalysisLocked() error {
	if p.eventAnalysisClosed {
		return fmt.Errorf("event analysis is shut down")
	}
	if p.eventRuntime != nil {
		return nil
	}
	fileCfg := fileanalysis.Config{}
	includeHeaders, includeEmailBody := false, false
	emailBodyLimit := 0
	if cfg := p.config.LogConfig; cfg != nil {
		fileCfg = fileanalysis.Config{MaxFileSize: cfg.FileMaxSize, MaxTotalSize: cfg.FileTotalSize, Extract: cfg.ExtractFiles, Directory: cfg.ExtractionDirectory}
		includeHeaders, includeEmailBody = cfg.IncludeHTTPHeaders, cfg.IncludeEmailBodyPreview
		emailBodyLimit = cfg.EmailBodyPreviewMaxBytes
	}
	runtime, err := eventanalysis.New(eventanalysis.Config{
		Dispatcher: p.eventDispatcher, Files: fileCfg,
		OnCountersSaturated:            func() { p.eventAnalysisCountersSaturated.Store(true) },
		OnRetentionCountersSaturated:   func() { p.eventAnalysisCountersSaturated.Store(true) },
		OnAssociationCountersSaturated: func() { p.eventAnalysisCountersSaturated.Store(true) },
		Policy:                         p.config.EventAnalysis,
		HTTP:                           p.config.HTTPAnalysis,
		SMTP:                           p.config.SMTPAnalysis,
		TLS:                            p.config.TLSAnalysis,
		IncludeHTTPHeaders:             includeHeaders, IncludeEmailBodyPreview: includeEmailBody, EmailBodyPreviewMaxBytes: emailBodyLimit,
		LiveExpiry:     true,
		DetectorNodeID: p.noticeAuthority(), DetectorGeneration: p.noticeGeneration,
		DisableDNSNotices:  !p.canonicalDNSOwner(),
		DNSNoticeAuthority: p.canonicalDNSOwner,
		OnLocalNotice:      p.handleLocalNotice,
	})
	if err != nil {
		return fmt.Errorf("initialize event analysis runtime: %w", err)
	}
	p.eventRuntime = runtime
	p.bindLocalEventClockLocked()
	return nil
}

// The tap source can be installed after eager event setup in New, or before
// a subscriber creates the runtime. Both paths bind the same pre-start owner.
func (p *Processor) bindLocalEventClockLocked() {
	if p.eventRuntime == nil {
		return
	}
	var clock *observationclock.Clock
	if local, ok := p.packetSource.(*source.LocalSource); ok && !local.IsFiniteReplay() {
		clock = local.ObservationClock()
	}
	p.eventRuntime.BindNativeLiveTCPClock(clock)
}

func (p *Processor) emitProtocolEvents(batchSource string, packets []*data.CapturedPacket) {
	p.emitProtocolEventsWithScope(batchSource, "", "", packets)
}

func (p *Processor) emitProtocolEventsWithScope(batchSource, producerSessionID, captureEpoch string, packets []*data.CapturedPacket) {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime == nil || !p.wantsEventAnalysisLocked() {
		return
	}
	producerNodeID, provenance := p.eventSource(batchSource)
	if err := p.eventRuntime.ObserveCaptured(eventanalysis.Source{NodeID: producerNodeID, CaptureSource: provenance.CaptureSource, ProducerSessionID: producerSessionID, CaptureEpoch: captureEpoch, ProcessorNodeIDs: provenance.ProcessorNodeIDs}, packets); err != nil {
		logger.Warn("Failed to analyze normalized protocol events", "source_id", batchSource, "error", err)
	}
}

func (p *Processor) eventSource(sourceID string) (string, events.SourceProvenance) {
	producerNodeID := sourceID
	if p.config.ProcessorID != "" && sourceID == p.config.ProcessorID+"-local" {
		producerNodeID = p.config.ProcessorID
	}
	provenance := events.SourceProvenance{CaptureSource: sourceID}
	if p.config.ProcessorID != "" {
		provenance.ProcessorNodeIDs = []string{p.config.ProcessorID}
	}
	return producerNodeID, provenance
}

// beginEventSubscription enables capture analysis only for event-mode nodes.
// Packet-mode subscriptions can still consume normalized upstream ingress.
func (p *Processor) beginEventSubscription() (func(), error) {
	p.eventAnalysisMu.Lock()
	defer p.eventAnalysisMu.Unlock()
	if p.eventAnalysisClosed {
		return nil, fmt.Errorf("event analysis is shut down")
	}
	if !p.monitorEventMode() {
		return func() {}, nil
	}
	if err := p.initializeEventAnalysisLocked(); err != nil {
		return nil, err
	}
	p.eventAnalysisSubscribers++
	return p.endEventSubscription, nil
}

func (p *Processor) endEventSubscription() {
	p.eventAnalysisMu.Lock()
	defer p.eventAnalysisMu.Unlock()
	p.eventAnalysisSubscribers--
	p.releaseUnusedEventAnalysisLocked()
}

func (p *Processor) releaseUnusedEventAnalysisLocked() {
	if p.eventRuntime != nil && !p.wantsEventAnalysisLocked() {
		p.eventRuntime.Close()
		p.finalEventStats = p.eventRuntime.Stats()
		p.eventRuntime = nil
	}
}

func (p *Processor) resetEventAnalysis() error {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime != nil {
		return p.eventRuntime.Reset()
	}
	return nil
}

func (p *Processor) eventAnalysisStats() eventanalysis.Stats {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime != nil {
		return p.eventRuntime.Stats()
	}
	return p.finalEventStats
}

// Raw forwarding nodes delegate findings to the upstream analysis authority.
// Event forwarding nodes own packet analysis; received events are never rescored.
func (p *Processor) canonicalDNSOwner() bool {
	if p.config.EventAnalysis == nil || !p.config.EventAnalysis.EffectiveDNS().DetectTunneling {
		return false
	}
	if p.config.UpstreamAddr == "" {
		return true
	}
	if p.upstreamManager != nil {
		return p.upstreamManager.ForwardingEvents()
	}
	return p.config.UpstreamForwardMode == "events"
}
func (p *Processor) noticeAuthority() string {
	if p.config.ProcessorID != "" {
		return p.config.ProcessorID
	}
	return "local"
}
func (p *Processor) handleLocalNotice(notice events.NoticeEvent) error {
	if p.noticeCommands == nil {
		return nil
	}
	if err := p.noticeCommands.HandleLocalNotice(context.Background(), notice); err != nil {
		logger.Warn("DNS notice command admission failed", "event_id", notice.Envelope().EventID, "error", err)
		return err
	}
	return nil
}

// NoticeStats separates detector decisions, producer drops and command outcomes.
// Relayed findings do not increment this node's detector/action counters.
type NoticeStats struct {
	// Runtime diagnostic lifetime, independent of command/log/dispatcher owners.
	CounterEpoch                                string
	CountersSaturated                           bool
	Emitted, Suppressed, Dropped, ActionDropped uint64
	Commands                                    NoticeCommandSinkStats
}

func (p *Processor) GetNoticeStats() NoticeStats {
	analysis := p.eventAnalysisStats()
	result := NoticeStats{CounterEpoch: analysis.CounterEpoch, CountersSaturated: analysis.OwnedCountersSaturated, Emitted: analysis.DNSNotices, Suppressed: analysis.DNSSuppressed, Dropped: analysis.DNSNoticeDropped, ActionDropped: analysis.DNSActionDropped}
	if p.noticeCommands != nil {
		result.Commands = p.noticeCommands.Stats()
	}
	return result
}
