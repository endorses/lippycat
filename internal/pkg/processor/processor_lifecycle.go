//go:build processor || tap || all

// Package processor - Lifecycle Management
//
// This file contains the processor lifecycle management methods:
//   - Start()                    - Initialize and start the processor server
//   - Shutdown()                 - Gracefully shut down all components
//   - createReuseAddrListener()  - Create TCP listener with SO_REUSEADDR
//
// The Start() method coordinates the initialization of:
//  1. Filter loading from persistence file
//  2. Unified PCAP writer (optional)
//  3. Per-call PCAP writer (VoIP, optional)
//  4. Auto-rotating PCAP writer (non-VoIP, optional)
//  5. Upstream processor connection (hierarchical mode)
//  6. Hunter monitor (stale connection cleanup)
//  7. Virtual interface manager (packet injection)
//  8. gRPC server with TLS and keepalive configuration
//
// The Shutdown() dependency order is:
//  1. stop ingress (cancel local PacketSource and reject new gRPC streams)
//  2. drain/force-stop gRPC handlers and wait for local producers
//  3. stop packet consumers (LI, upstream, virtual interfaces, subscribers)
//  4. drain and close unified, auto-rotate, and per-call PCAP writers
//
// No QueuePackets producer may remain when the unified writer is stopped.
package processor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	learnedpb "github.com/endorses/lippycat/api/gen/learnedrules"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/flow"
	"github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/endorses/lippycat/internal/pkg/vinterface"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

// Start begins processor operation
func (p *Processor) Start(ctx context.Context) (startErr error) {
	p.ctx, p.cancel = context.WithCancel(ctx)
	defer p.cancel()
	defer func() {
		if startErr != nil {
			startErr = errors.Join(startErr, p.Shutdown())
		}
	}()
	if local, ok := p.packetSource.(*source.LocalSource); ok {
		// The source clock may have been configured after SetPacketSource.
		p.eventAnalysisMu.Lock()
		p.bindLocalEventClockLocked()
		p.eventAnalysisMu.Unlock()
		if local.IsFiniteReplay() {
			if err := local.EnableReplayPassBoundaries(); err != nil {
				return fmt.Errorf("enable local replay pass boundaries: %w", err)
			}
		}
		// Match the scoped-call composition used by rawCallScope. Presentation
		// must be installed before admission for live physical scopes too;
		// internal lifecycle and writer identities remain fully scoped.
		if native := local.GetVoIPProcessor(); local.IsFiniteReplay() ||
			native != nil && native.LiveCorrelationIsolationEnabled() {
			if err := p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID); err != nil {
				return fmt.Errorf("configure scoped call display identity: %w", err)
			}
		}
	}

	p.RefreshLocalCallLifecycleObserver()

	// Repeat policy and file validation before lifecycle side effects, since
	// environment and credential files can change after construction.
	tlsCreds, err := validateProcessorSecurityConfig(p.config)
	if err != nil {
		return err
	}
	if err := p.prepareBestEffortReplayStartup(); err != nil {
		return fmt.Errorf("configure best-effort replay call identity: %w", err)
	}

	if err := p.prepareLIStorage(); err != nil {
		return fmt.Errorf("prepare LI storage: %w", err)
	}

	logger.Info("Processor starting", "processor_id", p.config.ProcessorID, "listen_addr", p.config.ListenAddr)
	// Load filters from persistence file
	if err := p.filterManager.Initialize(); err != nil {
		return fmt.Errorf("initialize managed filter storage: %w", err)
	}
	if target, ok := p.filterTarget.(*filtering.LocalTarget); ok && !target.IsPolicyInitialized() {
		if err := target.StageInitialFilters(p.filterManager.GetAll()); err != nil {
			return errors.New("stored filter policy is incompatible with local capture")
		}
	}
	if err := p.startSharedPolicy(p.ctx); err != nil {
		return fmt.Errorf("start shared filter policy: %w", err)
	}

	// Apply loaded filters to the filter target (needed for tap/local mode)
	// In distributed mode, filters are pushed when hunters connect.
	// In tap mode, we need to apply them immediately to the LocalTarget/ApplicationFilter.
	loadedFilters := p.filterManager.GetAll()
	if !p.defaultHunterFilterTarget() && p.localStartupPolicyAvailable() {
		if validator, ok := p.filterTarget.(interface {
			ValidateFilter(*management.Filter) error
		}); ok {
			for _, filter := range loadedFilters {
				if err := validator.ValidateFilter(filter); err != nil {
					return errors.New("stored filter policy is incompatible with local capture")
				}
			}
		}

		// Use batch apply if available (more efficient - rebuilds automaton once)
		if batchTarget, ok := p.filterTarget.(interface {
			ApplyFilterBatch([]*management.Filter) (uint32, error)
		}); ok {
			if _, err := batchTarget.ApplyFilterBatch(loadedFilters); err != nil {
				return errors.New("startup filter reconciliation failed")
			}
		} else {
			// Fall back to individual apply
			for _, filter := range loadedFilters {
				if _, err := p.filterTarget.ApplyFilter(filter); err != nil {
					return errors.New("startup filter reconciliation failed")
				}
			}
		}
	}

	// Initialize PCAP writer if configured
	if p.config.WriteFile != "" {
		writer, err := pcap.NewWriter(p.config.WriteFile)
		if err != nil {
			return fmt.Errorf("failed to initialize PCAP writer: %w", err)
		}
		p.pcapWriter = writer
		p.pcapWriter.Start(p.ctx)

		// Configure flow controller with PCAP queue metrics
		p.flowController.SetPCAPQueue(p.pcapWriter.QueueDepth, p.pcapWriter.QueueCapacity)
	}

	// Create listener with SO_REUSEADDR for fast restarts
	listener, err := createReuseAddrListener("tcp", p.config.ListenAddr)
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}
	p.listenerMu.Lock()
	p.listener = listener
	p.listenerMu.Unlock()
	if p.logSink != nil {
		if err := p.logSink.Start(p.ctx); err != nil {
			return fmt.Errorf("start structured log sink: %w", err)
		}
	}
	if p.noticeCommands != nil {
		// A separate lifetime lets shutdown drain accepted actions before cancellation.
		if err := p.noticeCommands.Start(context.Background()); err != nil {
			return fmt.Errorf("start notice command sink: %w", err)
		}
	}
	if p.eventDispatcher != nil {
		if err := p.eventDispatcher.Start(p.ctx); err != nil {
			return fmt.Errorf("start event dispatcher: %w", err)
		}
		if p.eventIngress != nil {
			if err := p.eventIngress.recover(); err != nil {
				return fmt.Errorf("recover event ingress WAL: %w", err)
			}
		}
		for _, metric := range p.eventDispatcher.QueueMetrics() {
			if !metric.FlowControl {
				continue
			}
			p.flowController.SetQueueSource(flow.QueuePressureSource{Name: metric.Name, Depth: metric.Depth, Capacity: metric.Capacity})
		}
	}
	if p.logSink != nil {
		p.flowController.SetQueueSource(flow.QueuePressureSource{Name: "structured_logs", Depth: p.logSink.QueueDepth, Capacity: p.logSink.QueueCapacity})
	}

	// Create gRPC server with TLS if configured
	serverOpts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(constants.MaxGRPCMessageSize),
		// Configure server-side keepalive enforcement
		// Lenient settings to survive network interruptions (laptop standby, etc.)
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second, // Minimum time between client pings
			PermitWithoutStream: true,             // Allow pings without active streams
		}),
		// Configure server keepalive parameters
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    30 * time.Second, // Send ping if no activity for 30s
			Timeout: 20 * time.Second, // Wait 20s for ping ack before closing connection
		}),
	}

	if p.config.TLSEnabled {
		serverOpts = append(serverOpts, grpc.Creds(tlsCreds))

		if p.config.TLSClientAuth {
			logger.Info("gRPC server using TLS with mutual authentication (mTLS)",
				"security", "strong authentication via client certificates")
		} else {
			logger.Warn("gRPC server using TLS WITHOUT mutual authentication",
				"security_risk", "hunters can connect without authentication",
				"recommendation", "enable TLSClientAuth for production deployments",
				"impact", "any network client can register as hunter and access packet data")

		}
	} else {
		logger.Warn("gRPC server using insecure connection (no TLS)",
			"security_risk", "packet data transmitted in cleartext, no authentication",
			"recommendation", "enable TLS with mutual authentication for production deployments",
			"severity", "CRITICAL")

	}

	// Add API key authentication if configured
	if p.config.AuthConfig != nil && p.config.AuthConfig.Enabled {
		validator := auth.NewValidator(*p.config.AuthConfig)
		serverOpts = append(serverOpts,
			grpc.UnaryInterceptor(auth.UnaryServerInterceptor(validator)),
			grpc.StreamInterceptor(auth.StreamServerInterceptor(validator)),
		)

		logger.Info("API key authentication enabled",
			"num_keys", len(p.config.AuthConfig.APIKeys),
			"security", "API key validation on all gRPC methods")

	}

	p.grpcServer = grpc.NewServer(append(serverOpts, signedwire.ServerOption())...)

	// Register packet, management, and normalized event services. Event
	// subscriptions are additive and do not alter packet subscription paths.
	p.registerGRPCServices(p.grpcServer)

	logger.Info("gRPC server created",
		"addr", listener.Addr().String(),
		"services", []string{"DataService", "ManagementService", "EventService"},
		"tls", p.config.TLSEnabled)

	// Start upstream connection manager if configured (hierarchical mode)
	// The connection manager handles automatic reconnection on failure
	if p.upstreamManager != nil {
		if err := p.upstreamManager.Start(); err != nil {
			return fmt.Errorf("failed to start upstream connection manager: %w", err)
		}
	}
	// Release analysis state after an explicitly negotiated packet fallback.
	p.eventAnalysisMu.Lock()
	p.releaseUnusedEventAnalysisLocked()
	p.eventAnalysisMu.Unlock()

	// Start hunter monitor (heartbeat monitoring and cleanup)
	p.hunterMonitor.Start(p.ctx)

	// Start call completion monitor (VoIP PCAP file management)
	if p.sessionOutputManager != nil {
		// Wire up voip processor cleanup if available (tap mode with LocalSource)
		if localSrc, ok := p.packetSource.(*source.LocalSource); ok {
			if native := localSrc.GetVoIPProcessor(); localSrc.IsFiniteReplay() || native != nil && native.LiveCorrelationIsolationEnabled() {
				p.sessionOutputManager.SetVoIPPortCleaner(replayCallPortCleaner{local: localSrc})
			} else {
				p.sessionOutputManager.SetVoIPPortCleaner(localSrc)
			}
		}
		p.sessionOutputManager.Start()
	}

	// Start LI Manager if configured (no-op if !li build)
	if err := p.startLIManager(); err != nil {
		return fmt.Errorf("failed to start LI manager: %w", err)
	}
	if err := p.startLIHandoverPolicy(p.ctx); err != nil {
		return fmt.Errorf("start LI capture authority: %w", err)
	}

	// Accept remote input only after LI state and startup policy reconciliation.
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		if err := p.grpcServer.Serve(listener); err != nil {
			logger.Error("gRPC server failed", "error", err)
		}
	}()

	// Start virtual interface if configured
	if p.vifManager != nil {
		if err := p.vifManager.Start(); err != nil {
			// Provide helpful error message for common errors
			if errors.Is(err, vinterface.ErrPermissionDenied) {
				logger.Error("Virtual interface requires elevated privileges",
					"error", err,
					"solution", "Run with sudo or add CAP_NET_ADMIN capability")
			} else if errors.Is(err, vinterface.ErrInterfaceExists) {
				logger.Error("Virtual interface already exists",
					"error", err,
					"solution", "Delete existing interface or choose a different name with --vif-name")
			} else {
				logger.Error("Failed to start virtual interface", "error", err)
			}
			logger.Warn("Continuing without virtual interface")
			p.vifManager = nil
		} else {
			logger.Info("Virtual interface started", "interface", p.vifManager.Name())
		}
	}

	logger.Info("Processor started", "listen_addr", p.config.ListenAddr)
	p.startPacketCustody(p.ctx)
	p.startMediaControl(p.ctx)
	p.startLearnedControl(p.ctx)

	// Start local capture loop if using LocalSource. Its startup and runtime
	// capture failures must fault the processor, not leave a serving empty node.
	var localResult chan error
	var localBatchesDone chan struct{}
	var localProcessingErr error
	if localSource, ok := p.packetSource.(*source.LocalSource); ok {
		if err := p.waitSharedPolicy(p.ctx); err != nil {
			return fmt.Errorf("wait for local capture policy: %w", err)
		}
		logger.Info("Starting local capture mode")
		localResult = make(chan error, 1)
		localBatchesDone = make(chan struct{})

		// Start the local source in a goroutine
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			err := localSource.Start(p.ctx)
			if err != nil {
				err = fmt.Errorf("local capture startup or runtime failed: %w", err)
			}
			localResult <- err
		}()

		// Start a goroutine to process batches from local source
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer close(localBatchesDone)
			localProcessingErr = p.consumeLocalSourceBatches(localSource)
		}()
	}

	// A finite local source closes Batches before publishing its result. Keep
	// processing and outputs alive until that accepted prefix has drained, even
	// when a later source record failed. External cancellation can still stop it.
	var localErr error
	select {
	case <-p.ctx.Done():
	case localErr = <-localResult:
		select {
		case <-localBatchesDone:
		case <-p.ctx.Done():
		}
	}
	// Join the local owner before reading its final cause. Caller cancellation
	// can race a reader fault whose attachment cleanup has not finished yet.
	shutdownErr := p.Shutdown()
	if localErr == nil {
		select {
		case localErr = <-localResult:
		default:
		}
	}
	// Shutdown has joined the local source and its sole batch consumer.
	return errors.Join(localErr, localProcessingErr, shutdownErr)
}

// consumeLocalSourceBatches hands the finite reader's final clock to analysis
// only after its accepted processing prefix has drained. Live remote streams
// sharing this runtime retain their independent lifecycle.
func (p *Processor) consumeLocalSourceBatches(local *source.LocalSource) error {
	var liveOutputErr error
	receivedBoundary := false
	for batch := range local.Batches() {
		receivedAt := time.Now()
		p.recordLocalPacketBatchReport(local, batch, receivedAt)
		if boundary := batch.ReplayPassBoundary; boundary != nil {
			ctx := p.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			err := p.finishLocalReplayPass(ctx, local.SourceID(), boundary.FinalObservation, boundary.FinalObservationKnown)
			boundary.Complete(err)
			batch.RunAfterProcess()
			receivedBoundary = true
			continue
		}
		if !local.IsFiniteReplay() && hasNativePCAPOriginals(batch) {
			// A live tap has no EOF pass marker to surface an acknowledged
			// forensic write failure. Join the real cause through Start.
			if err := p.processBatchChecked(batch); err != nil && liveOutputErr == nil {
				if p.ctx == nil || p.ctx.Err() == nil || !errors.Is(err, p.ctx.Err()) {
					liveOutputErr = fmt.Errorf("live tap original PCAP processing: %w", err)
					if p.cancel != nil {
						p.cancel()
					}
				}
			}
			continue
		}
		p.processBatch(batch)
	}
	if !local.IsFiniteReplay() || receivedBoundary {
		return liveOutputErr
	}
	// RADIUS normalization is independent of optional event sinks. Final source
	// progress is ordered after accepted normalization, including an excluded tail.
	at, known := local.FinalObservation()
	if err := p.finishLocalReplayPass(context.Background(), local.SourceID(), at, known); err != nil {
		logger.Error("Finalize local replay", "error", err)
	}
	return nil
}

// finishLocalReplayPass runs only at an ordered local control marker after
// native EOF and every preceding packet's processing callbacks have joined.
// Remote live captures retain independent clocks, flow identities and authority.
func (p *Processor) recordReplayPassFailure(err error) {
	if err == nil {
		return
	}
	p.replayFailureMu.Lock()
	if p.replayFailure == nil {
		p.replayFailure = err
	}
	p.replayFailureMu.Unlock()
}

func (p *Processor) finishLocalReplayPass(ctx context.Context, sourceID string, at time.Time, known bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p.replayFailureMu.Lock()
	failure := p.replayFailure
	p.replayFailureMu.Unlock()
	if failure != nil {
		return failure
	}
	if local, ok := p.packetSource.(*source.LocalSource); ok && local.IsFiniteReplay() {
		if err := p.finishLICapturePass(ctx, "replay/"+local.CurrentCaptureEpoch()); err != nil {
			return err
		}
	}
	var result error
	if p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents() {
		return errors.New("finite replay packet upstream has no pass custody boundary")
	}
	var retiringScope string
	if local, ok := p.packetSource.(*source.LocalSource); ok && local.IsFiniteReplay() && p.sessionOutputManager != nil {
		scope := "replay/" + local.CurrentCaptureEpoch()
		retiringScope = scope
		p.advanceCallAnalysisFinalObservation(scope, at, known)
		if err := p.sessionOutputManager.FinishCaptureScope(scope); err != nil {
			result = errors.Join(result, fmt.Errorf("finalize replay call outputs: %w", err))
		}
	}
	if p.autoRotatePcapWriter != nil {
		if err := p.autoRotatePcapWriter.Flush(); err != nil {
			result = errors.Join(result, err)
		}
	}
	p.radiusMu.Lock()
	if p.radiusCapture != nil {
		if known {
			p.radiusCapture.AdvanceDomain(clockdomain.Replay, at)
		}
		if err := p.radiusCapture.ResetDomain(clockdomain.Replay); err != nil {
			result = errors.Join(result, fmt.Errorf("finalize native replay RADIUS: %w", err))
		}
	}
	p.radiusMu.Unlock()
	p.eventAnalysisMu.RLock()
	if p.eventRuntime != nil {
		// Make native gap pages reachable before an excluded final observation
		// can expire their incomplete analysis. No future EOF time is invented.
		p.eventRuntime.EOFDomain(clockdomain.Replay)
		if known {
			p.eventRuntime.ExpireDomain(at, clockdomain.Replay)
		}
		// Final progress must not become the next explicit pass's high-water.
		// EOF is selective and preserves the shared file extraction quota/ledger.
		p.eventRuntime.EOFDomain(clockdomain.Replay)
	}
	p.eventAnalysisMu.RUnlock()
	if p.eventDispatcher != nil {
		if err := p.eventDispatcher.Flush(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("flush replay event outputs: %w", err))
		}
	}
	if p.upstreamEventRouter != nil {
		nodeID, _ := p.eventSource(sourceID)
		if err := p.upstreamEventRouter.WaitForSourceCustody(ctx, nodeID); err != nil {
			result = errors.Join(result, fmt.Errorf("settle replay upstream events: %w", err))
		}
	}
	if p.pcapWriter != nil {
		if err := p.pcapWriter.Flush(ctx); err != nil {
			result = errors.Join(result, fmt.Errorf("flush replay PCAP output: %w", err))
		}
	}
	if result == nil && retiringScope != "" {
		p.retireCallAnalysisScope(retiringScope)
	}
	return result
}

func (p *Processor) registerGRPCServices(registrar grpc.ServiceRegistrar) {
	if p.mediaControl != nil {
		management.RegisterMediaControlServiceServer(registrar, p.mediaControl.service)
		learnedpb.RegisterLearnedControlServiceServer(registrar, p.mediaControl.genericService)
	}
	if p.mediaControl == nil && p.learnedControl != nil {
		learnedpb.RegisterLearnedControlServiceServer(registrar, p.learnedControl.service)
	}
	p.registerPacketCustody(registrar)
	p.registerSharedPolicy(registrar)
	data.RegisterDataServiceServer(registrar, p)
	data.RegisterRelayDataServiceServer(registrar, p)
	management.RegisterManagementServiceServer(registrar, p)
	eventsv1.RegisterEventServiceServer(registrar, p.eventService)
}

// Shutdown gracefully shuts down the processor.
// Safe to call multiple times — only the first call performs cleanup.
func (p *Processor) Shutdown() error {
	p.shutdownOnce.Do(func() {
		p.bestEffortReplay.close()
		p.sealPreparedCallAdmission()
		logger.Info("Shutting down processor")

		if p.cancel != nil {
			p.cancel()
		}
		// Native parser ownership can precede LocalSource.Start. Join installed
		// callbacks even when preflight fails before a source context exists.
		if local, ok := p.packetSource.(*source.LocalSource); ok {
			local.Stop()
		}

		// Stop accepting streams and let handlers already inside processBatch
		// finish before any packet consumer is closed. A misbehaving client must
		// not make shutdown unbounded.
		if p.grpcServer != nil {
			timeout := p.config.GracefulShutdownTimeout
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			gracefulStopWithTimeout(p.grpcServer, timeout)
		}
		p.listenerMu.RLock()
		listener := p.listener
		p.listenerMu.RUnlock()
		if listener != nil {
			if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				logger.Warn("Failed to close processor listener", "error", err)
			}
		}

		// Includes the gRPC Serve goroutine and local source/consumer goroutines.
		// Once this returns there is no producer that can call processBatch.
		p.wg.Wait()
		p.shutdownErr = errors.Join(p.shutdownErr, p.closePacketCustody())
		p.abandonPreparedCalls()
		p.radiusMu.Lock()
		p.radiusCapture.Close()
		p.radiusMu.Unlock()
		p.shutdownErr = errors.Join(p.shutdownErr, p.closeMediaControl())
		if p.learnedControl != nil {
			p.shutdownErr = errors.Join(p.shutdownErr, p.learnedControl.store.Close())
		}
		p.closeLIHandoverPolicy()
		p.shutdownErr = errors.Join(p.shutdownErr, p.closeSharedPolicy())
		p.sdpDiagnostics.close()
		// Capture is closed before persistent LI drains, while administration,
		// delivery journals and file ownership remain available.
		if p.sessionOutputManager != nil {
			p.sessionOutputManager.Quiesce()
		}
		if p.callLifecycle != nil {
			p.callLifecycle.ShutdownAndWait()
			p.shutdownErr = errors.Join(p.shutdownErr, p.callLifecycle.Err())
		}

		p.eventAnalysisMu.Lock()
		p.eventAnalysisClosed = true
		p.releaseUnusedEventAnalysisLocked()
		p.eventAnalysisMu.Unlock()
		// Stop reliable-ingress retries before closing the dispatcher. Any batch
		// that has not crossed the volatile queue boundary remains in the WAL and
		// is excluded from the delivered checkpoint below.
		if p.eventIngress != nil {
			p.eventIngress.stopRetry()
		}
		eventsDrained := p.eventDispatcher == nil
		if p.eventDispatcher != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			if err := p.eventDispatcher.Close(shutdownCtx); err != nil {
				logger.Warn("Failed to close protocol event dispatcher", "error", err)
			} else {
				eventsDrained = true
			}
			cancel()
		}
		if p.eventIngress != nil && p.eventIngress.wal != nil {
			if eventsDrained {
				p.eventIngress.mu.Lock()
				checkpointErr := p.eventIngress.wal.checkpoint(p.eventIngress.delivered)
				allDelivered := ingressSessionsEqual(p.eventIngress.sessions, p.eventIngress.delivered)
				p.eventIngress.mu.Unlock()
				if checkpointErr != nil {
					logger.Warn("Failed to persist drained event ingress checkpoint", "error", checkpointErr)
				} else if allDelivered {
					if err := p.eventIngress.wal.reset(); err != nil {
						logger.Warn("Failed to checkpoint drained event ingress WAL", "error", err)
					}
				}
			}
			if err := p.eventIngress.wal.close(); err != nil {
				logger.Warn("Failed to close event ingress WAL", "error", err)
			}
		}

		// Stop LI Manager before releasing ownership: it can still remove filters.
		p.shutdownErr = errors.Join(p.shutdownErr, p.stopLIManager())
		if p.filterManager != nil {
			p.shutdownErr = errors.Join(p.shutdownErr, p.filterManager.Close())
		}

		// Shutdown detector to stop background goroutines
		if p.detector != nil {
			p.detector.Shutdown()
		}

		// Shutdown call correlator to stop cleanup goroutine
		if p.callCorrelator != nil {
			p.callCorrelator.Stop()
		}

		if p.noticeCommands != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			p.shutdownErr = errors.Join(p.shutdownErr, p.noticeCommands.Close(ctx))
			cancel()
		}

		// Stop lifecycle observation before closing session-owned writers.
		if p.sessionOutputManager != nil {
			if err := p.sessionOutputManager.Close(); err != nil {
				logger.Warn("Failed to close session output manager", "error", err)
			}
		}

		// Close auto-rotate PCAP writer
		if p.autoRotatePcapWriter != nil {
			if err := p.autoRotatePcapWriter.Close(); err != nil {
				logger.Warn("Failed to close auto-rotate PCAP writer", "error", err)
			}
		}

		// Stop unified PCAP writer
		if p.pcapWriter != nil {
			p.pcapWriter.Stop()
		}

		// Close TLS keylog writer
		if p.tlsKeylogWriter != nil {
			if err := p.tlsKeylogWriter.Close(); err != nil {
				logger.Warn("Failed to close TLS keylog writer", "error", err)
			}
		}

		// Disconnect upstream connection
		if p.upstreamManager != nil {
			p.upstreamManager.Disconnect()
		}

		// Stop hunter monitor
		if p.hunterMonitor != nil {
			p.hunterMonitor.Stop()
		}

		// Shutdown virtual interface
		if p.vifManager != nil {
			if err := p.vifManager.Shutdown(); err != nil {
				logger.Warn("Failed to shutdown virtual interface", "error", err)
			}
		}

		// Shutdown proxy manager (close all topology subscriptions)
		if p.proxyManager != nil {
			p.proxyManager.Shutdown(5 * time.Second)
		}

		// Shutdown downstream manager (close all downstream connections)
		if p.downstreamManager != nil {
			p.downstreamManager.Shutdown(5 * time.Second)
		}

		logger.Info("Processor shutdown complete")
	})
	return p.shutdownErr
}

func ingressSessionsEqual(a, b map[ingressSessionKey]ingressSession) bool {
	if len(a) != len(b) {
		return false
	}
	for key, state := range a {
		if b[key] != state {
			return false
		}
	}
	return true
}

type grpcStopper interface {
	GracefulStop()
	Stop()
}

func gracefulStopWithTimeout(server grpcStopper, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		server.GracefulStop()
		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-timer.C:
		logger.Warn("Graceful gRPC shutdown timed out; forcing stop", "timeout", timeout)
		server.Stop()
		<-done
	}
}

// ListenAddr returns the actual listening address of the processor.
// This is useful when the processor was started with port ":0" to get a dynamically
// allocated port. Returns an empty string if the processor hasn't started listening yet.
// This method is safe for concurrent access during processor startup.
func (p *Processor) ListenAddr() string {
	p.listenerMu.RLock()
	defer p.listenerMu.RUnlock()
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// createReuseAddrListener creates a TCP listener with SO_REUSEADDR enabled
// for fast restarts without waiting for TIME_WAIT
func createReuseAddrListener(network, address string) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockOptErr error
			err := c.Control(func(fd uintptr) {
				// Set SO_REUSEADDR to allow immediate rebind after restart
				sockOptErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			})
			if err != nil {
				return err
			}
			return sockOptErr
		},
	}
	return lc.Listen(context.Background(), network, address)
}
