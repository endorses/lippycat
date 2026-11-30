package source

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	"github.com/endorses/lippycat/internal/pkg/capture"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/fragmenttelemetry"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket/layers"
)

var ErrOfflinePolicyReplacement = errors.New("finite offline sources do not support capture-policy replacement or replay")

// Initial policy composition precedes the one owned pass. It does not open a
// source, alter an executing cursor, or authorize transport self-exclusion.
func (s *LocalSource) setOfflineBPFFilter(filter string, policyBoundary bool, predicate *bpfutil.Predicate) error {
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if filter == s.config.BPFFilter && predicate.Equal(s.offlinePredicate) {
		return nil
	}
	if s.started || s.stopped || !policyBoundary {
		return ErrOfflinePolicyReplacement
	}
	if err := validateOfflinePredicate(filter, predicate, nil); err != nil {
		return err
	}
	s.config.BPFFilter = filter
	s.offlinePredicate = predicate.Clone()
	s.learnedBaseUnrestricted = filter == ""
	return nil
}

func (s *LocalSource) applyInitialOfflinePolicy(ctx context.Context, filter string, predicate *bpfutil.Predicate, apply func() error) error {
	if apply == nil {
		return nil
	}
	s.boundaryMu.Lock()
	defer s.boundaryMu.Unlock()
	s.mu.Lock()
	if s.started || s.stopped {
		s.mu.Unlock()
		return ErrOfflinePolicyReplacement
	}
	if err := ctx.Err(); err != nil {
		s.mu.Unlock()
		return err
	}
	if err := validateOfflinePredicate(filter, predicate, nil); err != nil {
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()
	err := apply()
	if err == nil || sharedfilter.IsPolicyPublished(err) {
		s.mu.Lock()
		s.config.BPFFilter = filter
		s.offlinePredicate = predicate.Clone()
		s.learnedBaseUnrestricted = filter == ""
		s.mu.Unlock()
	}
	return err
}

// TCPAssemblerFinisher joins EOF delivery and all injection producers, then
// closes its owned injection channel. LocalSource keeps the injection consumer
// alive until that closure, including on cancellation, so completion callbacks
// cannot strand a producer. It must not close caller-owned unrelated channels.
type TCPAssemblerFinisher interface{ FinishCapture(context.Context) error }

func (s *LocalSource) validateOfflineConfig() error {
	if s.offlinePassCount() > 1 && (!s.replayPassBoundaries || s.replayPassRearm == nil) {
		return errors.New("repeated offline capture requires ordered pass boundaries and native rearm")
	}
	if s.config.OfflinePace && len(s.config.OfflineFiles) == 0 {
		return errors.New("timestamp pacing requires offline files")
	}
	if len(s.config.OfflineFiles) == 0 {
		return nil
	}
	if len(s.config.Interfaces) > 0 || s.config.CaptureInterfaces != nil || s.config.FilterInstaller != nil || s.config.Snaplen != 0 {
		return errors.New("offline files cannot be combined with live interfaces or live capture options")
	}
	maxFiles, err := capture.OfflineSourceArgumentLimit(s.config.OfflineReaderLimits)
	if err != nil {
		return err
	}
	if uint64(len(s.config.OfflineFiles)) > uint64(maxFiles) {
		return fmt.Errorf("offline capture supports at most %d sources", maxFiles)
	}
	for _, path := range s.config.OfflineFiles {
		if path == "" {
			return errors.New("offline source path is empty")
		}
	}
	s.mu.Lock()
	assembler, injection := s.tcpAssembler, s.tcpInjectionChan
	s.mu.Unlock()
	if assembler != nil || injection != nil {
		if _, ok := assembler.(TCPAssemblerFinisher); !ok {
			return errors.New("finite offline TCP reassembly requires a capture finisher")
		}
		s.smsMu.Lock()
		smsEnabled := s.smsFlow != nil || s.config.ProtocolMode == "voip"
		s.smsMu.Unlock()
		if smsEnabled {
			if _, ok := assembler.(interface{ DrainCapture(context.Context) error }); !ok {
				return errors.New("finite SMS reassembly requires ordered observation drain")
			}
		}
	}
	return nil
}

func (s *LocalSource) freezeOfflineConfig() error {
	var err error
	if s.config.IPv4Defrag == (capture.IPv4DefragConfig{}) {
		s.config.IPv4Defrag, err = capture.IPv4DefragConfigFromViper()
	} else {
		s.config.IPv4Defrag, err = s.config.IPv4Defrag.Resolve()
	}
	if err != nil {
		return fmt.Errorf("offline IPv4 configuration: %w", err)
	}
	if s.config.IPv6Defrag == (capture.IPv6DefragConfig{}) {
		s.config.IPv6Defrag, err = capture.IPv6DefragConfigFromViper()
	} else {
		s.config.IPv6Defrag, err = s.config.IPv6Defrag.Resolve()
	}
	if err != nil {
		return fmt.Errorf("offline IPv6 configuration: %w", err)
	}
	if s.config.ESPConfig == nil {
		cfg := capture.FreezeOfflineESPConfig()
		s.config.ESPConfig = &cfg
	}
	return s.config.ESPConfig.Validate()
}

func (s *LocalSource) recordOfflineError(err error) {
	if err == nil {
		return
	}
	s.offlineErrorMu.Lock()
	s.offlineError = errors.Join(s.offlineError, err)
	s.offlineErrorMu.Unlock()
}

// Cleanup retries retain the original terminal error tree, whose typed owner
// remains reachable even after its descriptors and reservations are released.
// Neither the source mutex nor the error-recording mutex is held during cleanup.
func (s *LocalSource) retryOfflineCleanup() {
	s.offlineCleanupMu.Lock()
	defer s.offlineCleanupMu.Unlock()
	s.offlineErrorMu.Lock()
	failure := s.offlineError
	s.offlineErrorMu.Unlock()
	if err := capture.RetryOfflineCleanup(failure); err != nil {
		logger.Error("Offline capture cleanup remains pending", "source_id", s.SourceID(), "error", err)
	}
}

func validateOfflinePredicate(filter string, predicate *bpfutil.Predicate, links []layers.LinkType) error {
	if predicate == nil {
		return validateLocalBPFFilter(filter, links)
	}
	for _, family := range [][]string{predicate.All, predicate.Any} {
		for _, clause := range family {
			if err := validateLocalBPFFilter(clause, links); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetCapturePredicate retains the managed clause boundaries for file replay.
func (s *LocalSource) SetCapturePredicate(filter string, predicate *bpfutil.Predicate) error {
	if s.IsFiniteReplay() {
		return s.setOfflineBPFFilter(filter, true, predicate)
	}
	return s.SetBPFFilter(filter)
}

func (s *LocalSource) ValidateCapturePredicate(filter string, predicate *bpfutil.Predicate) error {
	if s.IsFiniteReplay() && predicate != nil {
		s.mu.Lock()
		links := append([]layers.LinkType(nil), s.captureLinks...)
		s.mu.Unlock()
		return validateOfflinePredicate(filter, predicate, links)
	}
	return s.ValidateBPFFilter(filter)
}

func (s *LocalSource) captureOfflinePackets(ctx context.Context, filter string, ready chan<- captureStartResult) {
	buffer := s.packetBuffer.Load()
	defer buffer.CloseInputs()
	activated := false
	var fragments *sourceFragmentOwner
	if s.offlinePredicate != nil {
		filter = ""
	}
	err := capture.RunOfflineSourceOrderStream(ctx, s.config.OfflineFiles, filter, capture.CaptureOptions{
		OfflinePredicate:             s.offlinePredicate,
		OfflineReaderLimits:          s.config.OfflineReaderLimits,
		OnOfflineObservationComplete: s.recordFinalObservation,
		OfflinePace:                  s.config.OfflinePace,
		SourceNodeID:                 s.SourceID(), ESPConfig: s.config.ESPConfig, IPv4Defrag: s.config.IPv4Defrag, IPv6Defrag: s.config.IPv6Defrag,
		ReassembleIPFragments: s.config.ProtocolMode == "voip", OnOriginalRecord: s.stats.AddCaptured,
		OnCaptureActivation: func(epoch string) error {
			fragments = s.beginFragmentDiagnostics(epoch, fragmenttelemetry.ModeOfflineFinal)
			s.firstCaptureEpoch.CompareAndSwap(nil, &epoch)
			s.captureEpoch.Store(&epoch)
			s.currentReplayPass.Store(s.pendingReplayPass.Load())
			activated = true
			ready <- captureStartResult{}
			return nil
		},
		OnOfflineFragmentDiagnostics: func(summary capture.OfflineFragmentDiagnostics) {
			s.recordFragmentDiagnostics(fragments, summary)
		},
		OnRuntimeError: s.recordOfflineError,
	}, func(ctx context.Context, packets <-chan capture.PacketInfo) error {
		for packet := range packets {
			if err := s.finitePayload.acquire(ctx, packet); err != nil {
				return err
			}
			if err := buffer.SendBlockingContext(ctx, packet); err != nil {
				s.finitePayload.release()
				return err
			}
		}
		return nil
	})
	// The runner has joined all reader owners before returning. Retain its
	// cleanup capability even when activation failed before readiness.
	s.recordOfflineError(err)
	s.retryOfflineCleanup()
	if !activated {
		ready <- captureStartResult{err: err}
	}
}

// OfflineFragmentDiagnostics returns a detached final physical-pass summary and
// its actual capture epoch. Header validation alone does not make it available.
func (s *LocalSource) OfflineFragmentDiagnostics() (string, capture.OfflineFragmentDiagnostics, bool) {
	if owner := s.fragmentOwner.Load(); owner != nil && owner.mode == fragmenttelemetry.ModeOfflineFinal {
		if summary := owner.summary.Load(); summary != nil {
			return owner.epoch, *summary, true
		}
		return owner.epoch, capture.OfflineFragmentDiagnostics{}, false
	}
	return "", capture.OfflineFragmentDiagnostics{}, false
}

func (s *LocalSource) batchingOfflineLoop(buffer *capture.PacketBuffer) {
	// One injection consumer remains alive during EOF flush; raw workers never
	// contend with it for semantic messages or exit before its producers join.
	s.mu.Lock()
	assembler, injection := s.tcpAssembler, s.tcpInjectionChan
	s.mu.Unlock()
	var injectionWorkers sync.WaitGroup
	if injection != nil {
		injectionWorkers.Add(1)
		go func() { defer injectionWorkers.Done(); s.batchingWorkerLoop(nil, true, true) }()
	}
	// Capture order is semantic for finite inputs, including cross-flow clocks.
	// Keep live parallelism unchanged; finite raw ingress uses one worker.
	s.batchingWorkerWithInjection(buffer.Receive(), false)
	if s.config.ProtocolMode != "voip" {
		s.finishObservation()
	}

	if finisher, ok := assembler.(TCPAssemblerFinisher); ok {
		s.recordOfflineError(finisher.FinishCapture(s.ctx))
	}
	injectionWorkers.Wait()
	s.recordOfflineError(s.finishNativeCapture())
	if s.config.ProtocolMode == "voip" {
		s.finishObservation()
	}
	s.finishSMSObservation()
	s.sendBatch()
}

func (s *LocalSource) normalizeOfflinePacket(packet *data.CapturedPacket, info capture.PacketInfo) (*pipeline.PacketEnvelope, error) {
	return s.normalizeObservedPacket(packet, info, pipeline.SourcePCAPReplay)
}

// normalizeObservedPacket keeps local immutable packet storage native. The
// protobuf value carries metadata and selection only; it never owns queue data.
func (s *LocalSource) normalizeObservedPacket(packet *data.CapturedPacket, info capture.PacketInfo, kind pipeline.SourceKind) (*pipeline.PacketEnvelope, error) {
	if packet == nil || info.Packet == nil {
		return nil, errors.New("cannot normalize nil offline packet")
	}
	envelope := captureadapter.FromPacketInfo(info, kind)
	envelope.Source.NodeID = s.SourceID()
	observedRADIUS := false
	applyRADIUS := func() {
		if info.RADIUS != nil && envelope.RADIUSValidationError == nil {
			envelope.RADIUS = info.RADIUS.Clone()
			envelope.RADIUS.Packet = info.RADIUS.Packet
		}
		observedRADIUS = true
	}
	if err := grpcadapter.ApplyCapturedPacketAnnotationsWithMetadata(envelope, packet, func(envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
		// Restore the native shared packet span before a finite coexistence
		// check measures the RADIUS view imported by the transport adapter.
		applyRADIUS()
		return s.setPacketMetadata(envelope, metadata)
	}); err != nil {
		envelope.ReleaseForwardingPayload()
		return nil, err
	}
	if !observedRADIUS {
		applyRADIUS()
	}
	envelope.Source.ObservationDomain = packet.ObservationDomain
	envelope.Source.ObservationDomainKnown = packet.ObservationDomainKnown
	if kind == pipeline.SourcePCAPReplay || kind == pipeline.SourceLiveCapture {
		s.mu.Lock()
		native := s.voipProcessor
		s.mu.Unlock()
		if native != nil {
			envelope.Source.NativeCallDomain, envelope.Source.NativeCallDomainKnown = native.FileCorrelationDomainForInterface(info.Interface)
		}
	}
	if kind == pipeline.SourcePCAPReplay && envelope.Metadata != nil {
		envelope.Stages = envelope.Stages.With(pipeline.StageDetected).With(pipeline.StageAnalyzed)
	}
	return envelope, nil
}
