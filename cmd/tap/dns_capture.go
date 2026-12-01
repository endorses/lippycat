//go:build tap || all

package tap

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

type tapDNSTCPCompletion func(capture.PacketInfo, dns.PacketMessage, bool, time.Time)

// tapDNSNativeOwner shares the retention timeline with message enrichment.
// Canonical notice production remains owned by processor event analysis.
type tapDNSNativeOwner struct {
	*dns.PacketProcessor
	analysis *dns.Analyzer
	clock    *observationclock.Clock
	stop     sync.Once
	boundary atomic.Pointer[clockdomain.CaptureBoundary]
}

// Completed TCP messages can arrive after the old handle has joined. Fence
// their shared tunneling evidence using the epoch stamped on the original.
func (p *tapDNSNativeOwner) AdvanceCaptureBoundary(boundary clockdomain.CaptureBoundary) {
	if current := p.boundary.Load(); current != nil {
		if boundary.Generation < current.Generation {
			return
		}
		if boundary.Generation == current.Generation {
			next := *current
			next.CompleteActivation(boundary)
			boundary = next
		}
	}
	p.boundary.Store(&boundary)
	p.analysis.AdvanceCaptureBoundary(boundary)
}

func (p *tapDNSNativeOwner) ProcessPacket(info capture.PacketInfo) bool {
	if !p.clock.Replay() || info.ObservationTimeKnown {
		p.analysis.AdvanceObservation(info.ObservationTime)
	}
	return p.PacketProcessor.ProcessPacket(info)
}
func (p *tapDNSNativeOwner) AdvanceReplayObservation(at time.Time) error {
	p.analysis.AdvanceObservation(at)
	return p.PacketProcessor.AdvanceReplayObservation(at)
}
func (p *tapDNSNativeOwner) AdvanceObservation() error {
	p.analysis.AdvanceObservation(time.Time{})
	return p.PacketProcessor.AdvanceObservation()
}
func (p *tapDNSNativeOwner) FinishCapture(ctx context.Context) error {
	err := p.PacketProcessor.FinishCapture(ctx)
	if err == nil {
		p.stop.Do(p.analysis.Stop)
	}
	return err
}
func tapDNSProtocolPassFactory(s *source.LocalSource, af *hunter.ApplicationFilter, config tapDNSConfig) tapCapturePassFactory {
	config.Native.Ports = slices.Clone(config.Native.Ports)
	config.Domains = slices.Clone(config.Domains)
	if config.Native.Correlation != nil {
		owned := *config.Native.Correlation
		config.Native.Correlation = &owned
	}
	return func(ctx context.Context) (tapCapturePass, error) {
		owner, err := newTapDNSNativeOwner(ctx, s, af, config)
		if err != nil {
			return tapCapturePass{}, err
		}
		return tapCapturePass{Close: func() error { return owner.FinishCapture(context.Background()) }}, nil
	}
}

func newTapDNSNativeOwner(ctx context.Context, s *source.LocalSource, af *hunter.ApplicationFilter, config tapDNSConfig) (*tapDNSNativeOwner, error) {
	cfg := config.Native
	clock := tapNativeProtocolClock(s)
	cfg.ObservationClock = clock
	analysis := dns.NewAnalyzerWithObservationClock(config.DetectTunneling, clock)
	owner := &tapDNSNativeOwner{analysis: analysis, clock: clock}
	provider := hunter.NewDNSPacketSelectionProvider(af, config.Domains, func(message dns.PacketMessage) {
		analysis.AnalyzeMessage(message)
	}, func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
		err := s.PublishRetainedPacket(info, metadata, validate, release)
		if errors.Is(err, source.ErrRetainedSelectionRejected) {
			return errors.Join(dns.ErrPacketSelectionRejected, err)
		}
		return err
	}, s.RecordNativeAnalysisLoss)
	if config.publishTCPCompletion != nil {
		var prepare func() bool
		if s.IsFiniteReplay() {
			prepare = func() bool {
				return config.wantsTCPCompletion() && s.DrainPacketsBeforeNativeCompletion() == nil
			}
		}
		provider.SetDNSTCPCompletionPublisher(prepare, func(info capture.PacketInfo, message dns.PacketMessage, filtered bool) {
			if boundary := owner.boundary.Load(); boundary != nil && !boundary.Allows(message.ObservationScope.CaptureEpoch(), message.CaptureInfo.Timestamp, message.TimestampKnown) {
				return
			}
			config.publishTCPCompletion(info, message, filtered, clock.Now())
		})
	}
	processor, err := dns.NewPacketProcessor(ctx, provider, cfg)
	if err != nil {
		analysis.Stop()
		return nil, err
	}
	owner.PacketProcessor = processor
	if err := s.SetReportingNativePacketProcessor(owner); err != nil {
		processor.Close()
		analysis.Stop()
		return nil, err
	}
	return owner, nil
}
