//go:build tap || all

package tap

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// tapHTTPNativeOwner adapts the native HTTP producer to the existing source
// lifecycle. A policy boundary joins old parser publication before downstream
// custody settles; only then may Resume replace the store and framing owner.
type tapHTTPNativeOwner struct {
	mu          sync.Mutex
	processor   *httpcapture.HTTPPacketProcessor
	create      func(context.Context) (*httpcapture.HTTPPacketProcessor, error)
	replayDrain func() error
	finishDone  chan struct{}
	terminal    bool
}

func (p *tapHTTPNativeOwner) current() *httpcapture.HTTPPacketProcessor {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.processor
}
func (p *tapHTTPNativeOwner) ProcessPacket(info capture.PacketInfo) bool {
	return p.current().ProcessPacket(info)
}
func (p *tapHTTPNativeOwner) AdvanceReplayObservation(at time.Time) error {
	owner := p.current()
	if p.replayDrain == nil {
		return owner.AdvanceReplayObservation(at)
	}
	boundary, err := owner.AdvanceReplayObservationAndJoin(at)
	if err != nil || !boundary {
		return err
	}
	return p.replayDrain()
}
func (p *tapHTTPNativeOwner) RecordFinalReplayObservation(at time.Time) error {
	return p.current().RecordFinalReplayObservation(at)
}
func (p *tapHTTPNativeOwner) finishCurrent(ctx context.Context) error {
	p.mu.Lock()
	if p.finishDone == nil {
		p.finishDone = make(chan struct{})
		done, owner := p.finishDone, p.processor
		go func() { owner.FinishCapture(); close(done) }()
	}
	done := p.finishDone
	p.mu.Unlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *tapHTTPNativeOwner) FinishCapture(ctx context.Context) error {
	p.mu.Lock()
	p.terminal = true
	p.mu.Unlock()
	return p.finishCurrent(ctx)
}
func (p *tapHTTPNativeOwner) QuiescePolicy(ctx context.Context) error { return p.finishCurrent(ctx) }
func (p *tapHTTPNativeOwner) ResumePolicy(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.terminal || p.finishDone == nil {
		return errors.New("HTTP policy owner is not resumable")
	}
	select {
	case <-p.finishDone:
	default:
		return errors.New("HTTP policy owner has not joined")
	}
	p.processor.Close()
	owner, err := p.create(ctx)
	if err != nil {
		p.terminal = true
		return err
	}
	p.processor, p.finishDone = owner, nil
	return nil
}
func (p *tapHTTPNativeOwner) close() error {
	if err := p.FinishCapture(context.Background()); err != nil {
		return err
	}
	p.current().Close()
	return nil
}

func tapHTTPProtocolPassFactory(s *source.LocalSource, af *hunter.ApplicationFilter, config tapHTTPConfig, packetLimit int) tapCapturePassFactory {
	config.Ports = slices.Clone(config.Ports)
	config.Content.HostPatterns = slices.Clone(config.Content.HostPatterns)
	config.Content.URLPatterns = slices.Clone(config.Content.URLPatterns)
	config.Content.Methods = slices.Clone(config.Content.Methods)
	config.Content.StatusCodes = slices.Clone(config.Content.StatusCodes)
	config.Content.UserAgentPatterns = slices.Clone(config.Content.UserAgentPatterns)
	config.Content.ContentTypePatterns = slices.Clone(config.Content.ContentTypePatterns)
	config.Content.Keywords = slices.Clone(config.Content.Keywords)
	return func(ctx context.Context) (tapCapturePass, error) {
		cfg, err := config.streamProcessorConfig(packetLimit)
		if err != nil {
			return tapCapturePass{}, err
		}
		if clock := s.ObservationClock(); !s.IsFiniteReplay() && clock != nil && !clock.Replay() {
			cfg.Reassembly.Clock = pipeline.WithObservationNow(cfg.Reassembly.Clock, clock.Now)
		}
		provider := hunter.NewHTTPPacketSelectionProvider(af, func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
			err := s.PublishRetainedPacket(info, metadata, validate, release)
			if errors.Is(err, source.ErrRetainedSelectionRejected) {
				return errors.Join(httpcapture.ErrHTTPSelectionRejected, err)
			}
			return err
		}, s.RecordNativeAnalysisLoss)
		provider.SetHTTPRequestPublisher(config.publishRequest)
		var replayDrain func() error
		if config.publishRequest != nil && s.IsFiniteReplay() {
			replayDrain = s.DrainPacketsBeforeNativeCompletion
		}
		create := func(ctx context.Context) (*httpcapture.HTTPPacketProcessor, error) {
			return httpcapture.NewHTTPPacketProcessor(ctx, provider, httpcapture.NewContentFilter(config.Content), cfg)
		}
		processor, err := create(ctx)
		if err != nil {
			return tapCapturePass{}, err
		}
		owner := &tapHTTPNativeOwner{processor: processor, create: create, replayDrain: replayDrain}
		if err := s.SetReportingNativePacketProcessor(owner); err != nil {
			processor.Close()
			return tapCapturePass{}, err
		}
		return tapCapturePass{Close: owner.close}, nil
	}
}
