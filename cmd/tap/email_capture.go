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
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// tapEmailNativeOwner keeps all configured mail protocols in one bounded store
// and joins completed-original publication before a capture policy is replaced.
type tapEmailNativeOwner struct {
	mu         sync.Mutex
	processor  *email.EmailPacketProcessor
	create     func(context.Context) (*email.EmailPacketProcessor, error)
	finishDone chan struct{}
	finishErr  error
	terminal   bool
}

func (p *tapEmailNativeOwner) current() *email.EmailPacketProcessor {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.processor
}
func (p *tapEmailNativeOwner) ProcessPacket(info capture.PacketInfo) bool {
	return p.current().ProcessPacket(info)
}
func (p *tapEmailNativeOwner) AdvanceReplayObservation(at time.Time) error {
	return p.current().AdvanceReplayObservation(at)
}
func (p *tapEmailNativeOwner) finishCurrent(ctx context.Context) error {
	p.mu.Lock()
	if p.finishDone == nil {
		p.finishDone = make(chan struct{})
		done, owner := p.finishDone, p.processor
		go func() {
			err := owner.FinishCapture(context.Background())
			p.mu.Lock()
			p.finishErr = err
			close(done)
			p.mu.Unlock()
		}()
	}
	done := p.finishDone
	p.mu.Unlock()
	select {
	case <-done:
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.finishErr
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *tapEmailNativeOwner) FinishCapture(ctx context.Context) error {
	p.mu.Lock()
	p.terminal = true
	p.mu.Unlock()
	return p.finishCurrent(ctx)
}
func (p *tapEmailNativeOwner) QuiescePolicy(ctx context.Context) error {
	return p.finishCurrent(ctx)
}
func (p *tapEmailNativeOwner) ResumePolicy(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.terminal || p.finishDone == nil {
		return errors.New("email policy owner is not resumable")
	}
	select {
	case <-p.finishDone:
	default:
		return errors.New("email policy owner has not joined")
	}
	if p.finishErr != nil {
		return p.finishErr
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
func (p *tapEmailNativeOwner) close() error {
	err := p.FinishCapture(context.Background())
	p.current().Close()
	return err
}

func tapEmailPublisher(s *source.LocalSource) hunter.MailPacketPublisher {
	return func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
		err := s.PublishRetainedPacket(info, metadata, validate, release)
		if err != nil && !errors.Is(err, source.ErrRetainedSelectionRejected) {
			// The native gateway does not count refused originals: hunter
			// transports own their losses, while this local adapter owns ours.
			s.RecordNativeAnalysisLoss("mail_publication_refused", 1)
		}
		return err
	}
}

func tapEmailProtocolPassFactory(s *source.LocalSource, af *hunter.ApplicationFilter, config tapEmailConfig, packetLimit int) tapCapturePassFactory {
	config.Ports = slices.Clone(config.Ports)
	config.NativePorts.SMTP = slices.Clone(config.NativePorts.SMTP)
	config.NativePorts.POP3 = slices.Clone(config.NativePorts.POP3)
	config.NativePorts.IMAP = slices.Clone(config.NativePorts.IMAP)
	config.Content.AddressPatterns = slices.Clone(config.Content.AddressPatterns)
	config.Content.SenderPatterns = slices.Clone(config.Content.SenderPatterns)
	config.Content.RecipientPatterns = slices.Clone(config.Content.RecipientPatterns)
	config.Content.SubjectPatterns = slices.Clone(config.Content.SubjectPatterns)
	config.Content.MailboxPatterns = slices.Clone(config.Content.MailboxPatterns)
	config.Content.CommandPatterns = slices.Clone(config.Content.CommandPatterns)
	config.Content.Keywords = slices.Clone(config.Content.Keywords)
	return func(ctx context.Context) (tapCapturePass, error) {
		cfg, err := config.streamProcessorConfig(packetLimit)
		if err != nil {
			return tapCapturePass{}, err
		}
		if clock := s.ObservationClock(); !s.IsFiniteReplay() && clock != nil && !clock.Replay() {
			cfg.LiveObservationNow = clock.Now
		}
		provider := hunter.NewMailPacketSelectionProvider(af, tapEmailPublisher(s), s.RecordNativeAnalysisLoss)
		provider.SetSMTPCompletionPublisher(config.publishSMTP)
		create := func(ctx context.Context) (*email.EmailPacketProcessor, error) {
			return email.NewNativeMailPacketProcessorChecked(ctx, provider, email.NewContentFilter(config.Content), cfg, config.NativePorts)
		}
		processor, err := create(ctx)
		if err != nil {
			return tapCapturePass{}, err
		}
		owner := &tapEmailNativeOwner{processor: processor, create: create}
		if err := s.SetReportingNativePacketProcessor(owner); err != nil {
			processor.Close()
			return tapCapturePass{}, err
		}
		return tapCapturePass{Close: owner.close}, nil
	}
}

var _ source.NativePacketProcessor = (*tapEmailNativeOwner)(nil)
var _ source.NativePolicyOwner = (*tapEmailNativeOwner)(nil)
