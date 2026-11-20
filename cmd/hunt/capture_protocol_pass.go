//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/tcpsipcount"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/voip"
)

func hunterTLSProtocolPassFactory(config tlscapture.PacketProcessorConfig) hunter.CaptureProtocolPassFactory {
	config.Ports = slices.Clone(config.Ports)
	return func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
		pass := config
		pass.ObservationClock = observationclock.NewLive(nil)
		if h.IsOfflineCapture() {
			pass.ObservationClock = observationclock.NewReplay()
		}
		processor, err := tlscapture.NewPacketProcessor(ctx, h, pass)
		if err != nil {
			return hunter.CaptureProtocolPass{}, err
		}
		return hunter.CaptureProtocolPass{Processor: processor, Close: func() error { processor.Close(); return nil }}, nil
	}
}

func hunterDNSProtocolPassFactory(config dnscapture.PacketProcessorConfig) hunter.CaptureProtocolPassFactory {
	return func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
		pass := config
		pass.ObservationClock = observationclock.NewLive(nil)
		if h.IsOfflineCapture() {
			pass.ObservationClock = observationclock.NewReplay()
		}
		processor, err := dnscapture.NewPacketProcessor(ctx, h, pass)
		if err != nil {
			return hunter.CaptureProtocolPass{}, err
		}
		return hunter.CaptureProtocolPass{Processor: processor, Close: func() error { processor.Close(); return nil }}, nil
	}
}

func hunterEmailProtocolPassFactory(config hunterEmailConfig) hunter.CaptureProtocolPassFactory {
	return func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
		content := email.NewContentFilter(config.Content)
		smtp := email.SMTPStreamFactoryConfig{MaxGoroutines: 1000, CleanupInterval: 30 * time.Second, ServerPorts: config.Ports, CaptureBody: config.CaptureBody, MaxBodySize: config.MaxBodySize}
		constructor := email.NewEmailPacketProcessorChecked
		if config.Protocol == "pop3" {
			constructor = email.NewPOP3PacketProcessorChecked
		}
		if config.Protocol == "imap" {
			constructor = email.NewIMAPPacketProcessorChecked
		}
		if config.Protocol == "all" {
			constructor = func(ctx context.Context, forwarder email.EmailPacketForwarder, filter *email.ContentFilter, options email.SMTPStreamFactoryConfig) (*email.EmailPacketProcessor, error) {
				return email.NewNativeMailPacketProcessorChecked(ctx, forwarder, filter, options, config.NativePorts)
			}
		}
		processor, err := constructor(ctx, h, content, smtp)
		if err != nil {
			return hunter.CaptureProtocolPass{}, err
		}
		logger.Info("Email hunter initialized with TCP reassembly and content filtering", "protocol", config.Protocol, "has_sender_filter", len(config.Content.SenderPatterns) > 0, "has_recipient_filter", len(config.Content.RecipientPatterns) > 0, "has_subject_filter", len(config.Content.SubjectPatterns) > 0, "has_keywords", len(config.Content.Keywords) > 0, "capture_body", smtp.CaptureBody)
		return hunter.CaptureProtocolPass{Processor: processor, Close: func() error { processor.Close(); return nil }}, nil
	}
}

func hunterVoIPProtocolPassFactory(config hunter.Config, stream voip.Config, policies voip.CapturePolicies) hunter.CaptureProtocolPassFactory {
	return func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
		// Clocks and native correlation belong to this pass. The configured retention
		// owner, authorization resolver and admission session remain run-owned.
		pass := stream
		if collector := h.GetStatsCollector(); collector != nil {
			pass.TCPDiagnostics = collector.EnsureTCPDiagnostics()
		} else if pass.TCPDiagnostics == nil {
			// Literal test owners lack a run collector; retain local diagnostics only.
			pass.TCPDiagnostics = tcpsipcount.New()
		}
		pass.ObservationClock = observationclock.NewLive(nil)
		if h.IsOfflineCapture() {
			pass.ObservationClock = observationclock.NewReplay()
		}
		if config.MediaAdmission != nil {
			return newScopedVoIPProtocolPass(ctx, h, config.MediaAdmission.Config, config.Interfaces, pass, config.MediaAdmission, policies)
		}
		if len(config.VoIPInterfaceDomains) > 0 {
			return newScopedVoIPProtocolPass(ctx, h, mediaadmission.Config{InterfaceDomains: config.VoIPInterfaceDomains}, config.Interfaces, pass, nil, policies)
		}
		return newVoIPProtocolPass(ctx, h, pass, policies)
	}
}

func newVoIPProtocolPass(ctx context.Context, h *hunter.Hunter, config voip.Config, policies voip.CapturePolicies) (hunter.CaptureProtocolPass, error) {
	tracker := voip.NewCallTrackerWithConfig(&config)
	buffer := voip.NewBufferManagerWithObservationClock(5*time.Second, 200, config.ObservationClock)
	owner := newHunterVoIPCaptureOwner(ctx, tracker, h, buffer, config)
	closeOwner := func() error { err := owner.Close(); tracker.Shutdown(); buffer.Close(); return err }
	if err := owner.SetCapturePolicies(policies, hunterMediaResolver(h)); err != nil {
		return hunter.CaptureProtocolPass{}, errors.Join(err, closeOwner())
	}
	if err := owner.SetSMSConfig(config.SMS); err != nil {
		return hunter.CaptureProtocolPass{}, errors.Join(err, closeOwner())
	}
	logger.Info("VoIP hunter initialized with full TCP reassembly", "tcp_handler", "HunterForwardHandler", "tcp_assembler", "reassembly.Assembler", "udp_handler", "UDPPacketHandler", "buffer_manager", "enabled", "features", "TCP SIP reassembly, UDP SIP buffering, UDP RTP buffering")
	return hunter.CaptureProtocolPass{Processor: owner, Start: owner.start, Close: closeOwner}, nil
}

func newScopedVoIPProtocolPass(ctx context.Context, h *hunter.Hunter, domains mediaadmission.Config, interfaces []string, config voip.Config, session *admissionintegration.Session, policies voip.CapturePolicies) (hunter.CaptureProtocolPass, error) {
	router, err := newScopedHunterRouter(ctx, h, domains, interfaces, config, session)
	if err != nil {
		return hunter.CaptureProtocolPass{}, err
	}
	if err := router.SetCapturePolicies(policies, hunterMediaResolver(h)); err != nil {
		return hunter.CaptureProtocolPass{}, errors.Join(err, router.Close())
	}
	start := func() {
		for _, scope := range router.domains {
			scope.owner.start()
		}
	}
	return hunter.CaptureProtocolPass{Processor: router, Start: start, Close: router.Close}, nil
}
