//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/spf13/viper"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// SetHTTPKeylogRequested records the resolved hunter.http keylog file/pipe
// settings without retaining either path. Direct callers may omit this and
// use the existing Viper configuration.
func (c *Config) SetHTTPKeylogRequested(requested bool) {
	c.httpKeylogRequested = &requested
}

// ValidateReliableHTTPKeylog checks the normalized packet profile before
// command preparation or access to a reliable spool.
func (c Config) ValidateReliableHTTPKeylog() error {
	if c.Packets.DeliveryProfile != "reliable" {
		return nil
	}
	var requested bool
	if c.httpKeylogRequested == nil {
		requested = viper.GetString("hunter.http.tls_keylog") != "" || viper.GetString("hunter.http.tls_keylog_pipe") != ""
	} else {
		requested = *c.httpKeylogRequested
	}
	if requested || viper.GetString("http.tls_keylog") != "" || viper.GetBool("http.tls_decryption_enabled") {
		return errors.New("reliable raw packets do not support HTTP TLS keylog capture: matched-session key attachment and acknowledged key delivery are not implemented")
	}
	return nil
}

func (h *Hunter) configureReliablePackets() error {
	if h.config.ForwardMode == "" {
		h.config.ForwardMode = "packets"
	}
	config, err := h.config.Packets.Normalize()
	if err != nil {
		return err
	}
	h.config.Packets = config
	if h.config.FilterPolicy.Owner == "li" && (config.DeliveryProfile != "reliable" || config.Spool.Protection != "encrypted" || h.config.ForwardMode != "packets") {
		return errors.New("LI-owned capture requires reliable encrypted raw packets")
	}
	if h.config.FilterPolicy.Owner == "li" {
		if h.config.VoIPSignallingPolicy == "all" {
			return errors.New("LI-owned capture requires task-selected signalling; signalling-policy all is unsupported")
		}
		if h.config.NoFilterPolicy != "" && h.config.NoFilterPolicy != "deny" {
			return errors.New("LI-owned capture requires no-filter-policy deny")
		}
		h.config.NoFilterPolicy = "deny"
	}
	if config.DeliveryProfile != "reliable" {
		return nil
	}
	if err := h.config.ValidateReliableHTTPKeylog(); err != nil {
		return err
	}
	if h.config.ForwardMode != "packets" || h.config.EventFallbackToPackets {
		return errors.New("reliable raw packets require packet mode without event fallback")
	}
	if !h.config.TLSEnabled || h.config.TLSSkipVerify || h.config.TLSCertFile == "" || h.config.TLSKeyFile == "" {
		return errors.New("reliable raw packets require verified mutual TLS")
	}
	if h.config.DiskBufferEnabled {
		if err := hunterconfig.CheckPacketDiskOverflow(config.DeliveryProfile, h.IsOfflineCapture(), h.config.PreserveFragmentOriginals); err != nil {
			return err
		}
	}
	verifier, err := packetreceipt.LoadVerifier(config.DestinationID, config.TrustedCert)
	if err != nil {
		return err
	}
	spoolConfig, err := config.SpoolConfig(h.config.HunterID)
	if err != nil {
		return err
	}
	var storageKeys []*securestore.Keyring
	if spoolConfig.Keys != nil {
		storageKeys = append(storageKeys, spoolConfig.Keys)
	}
	if keyring := h.filterManager.CapturePolicyStorageKeyring(); keyring != nil {
		storageKeys = append(storageKeys, keyring)
	}
	if err := securestore.CheckIndependent(storageKeys...); err != nil {
		return fmt.Errorf("capture storage keys must be independent: %w", err)
	}
	spool := h.packetSpool
	if spool == nil {
		spool, err = packetspool.Open(spoolConfig)
		if err != nil {
			return err
		}
	}
	if (spool.LiveFragmentOriginalsVersion() != 0 || spool.OfflineTCPOriginalsVersion() != 0 || spool.LiveTCPOriginalsVersion() != 0 ||
		h.config.preservesLiveFragmentOriginals() || h.PreserveTCPOriginals() || h.config.preservesLiveTCPOriginals()) && !h.config.supportsPhysicalCustodyAuthority() {
		err = errors.New("a packet spool prepared for these physical originals does not support learned or LI capture authority")
	} else if h.PreserveFragmentedTCPOriginals() && !h.IsOfflineCapture() || spool.LiveTCPOriginalsVersion() == packetwire.LiveTCPFragmentOriginalsVersion {
		err = h.prepareReliableLiveFragmentedTCP(spool)
	} else if h.PreserveFragmentedTCPOriginals() || spool.OfflineTCPOriginalsVersion() == packetwire.OfflineTCPFragmentOriginalsVersion {
		err = h.prepareReliableFragmentedTCPReplay(spool)
	} else if h.config.preservesLiveFragmentOriginals() {
		err = spool.PrepareLiveFragmentOriginals(packetwire.LiveFragmentOriginalsVersion)
	} else if h.config.preservesLiveTCPOriginals() {
		err = spool.PrepareLiveTCPOriginals(packetwire.LiveTCPOriginalsVersion)
	} else if h.PreserveTCPOriginals() {
		err = spool.PrepareOfflineTCPOriginals(packetwire.OfflineTCPOriginalsVersion)
	} else if h.IsOfflineCapture() {
		if h.config.PreserveFragmentOriginals {
			err = spool.PrepareFragmentOriginals(packetwire.FragmentOriginalsVersion)
		} else {
			err = spool.PrepareOfflineProvenance(packetwire.OfflineProvenanceVersion)
		}
	}
	if err != nil {
		if h.packetSpool == nil {
			if closeErr := spool.Close(); closeErr != nil {
				logger.Error("Close packet spool after physical provenance preparation failure", "error", closeErr)
				return errors.Join(err, closeErr)
			}
		}
		return err
	}
	delivery, err := packetforwarding.NewDeliveryCountersWithForwarded(spool, func(count uint64) {
		h.statsCollector.IncrementForwarded(count)
		counterutil.AddWithMarker(&h.packetReplay, count, h.statsCollector.MarkCountersSaturated)
	})
	if err != nil {
		if h.packetSpool == nil {
			if closeErr := spool.Close(); closeErr != nil {
				logger.Error("Close packet spool after delivery counter setup failure", "error", closeErr)
				return errors.Join(err, closeErr)
			}
		}
		return err
	}
	h.packetSpool, h.packetReceiptVerifier, h.packetDelivery = spool, verifier, delivery
	h.statsCollector.EnableRawDestinationRefusalCounters()
	return nil
}

// prepareReliableLiveFragmentedTCP binds one live capture to an exact native
// storage profile. Its transport carries no file or standalone fragment modes.
func (h *Hunter) prepareReliableLiveFragmentedTCP(spool *packetspool.Spool) error {
	const version = packetwire.LiveTCPFragmentOriginalsVersion
	if selected := spool.LiveTCPOriginalsVersion(); selected != 0 && selected != version {
		return fmt.Errorf("packet spool already uses live TCP originals version %d: %w", selected, packetwire.ErrLiveTCPOriginalsUnsupported)
	}
	if h.IsOfflineCapture() || h.config.PreserveFragmentOriginals || spool.OfflineProvenanceVersion() != 0 ||
		spool.FragmentOriginalsVersion() != 0 || spool.LiveFragmentOriginalsVersion() != 0 || spool.OfflineTCPOriginalsVersion() != 0 {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	config := h.config
	config.PreserveFragmentedTCPOriginals = true
	if err := ValidateOfflinePacketDelivery(config); err != nil {
		return err
	}
	if err := spool.PrepareLiveTCPOriginals(version); err != nil {
		return err
	}
	if err := h.captureManager.RetainLiveTCPFragmentOriginals(); err != nil {
		return err
	}
	h.config.PreserveFragmentedTCPOriginals = true
	return nil
}

// prepareReliableFragmentedTCPReplay binds one finite capture to an exact
// storage profile. A sealed spool can recover without any new input.
func (h *Hunter) prepareReliableFragmentedTCPReplay(spool *packetspool.Spool) error {
	const version = packetwire.OfflineTCPFragmentOriginalsVersion
	if selected := spool.OfflineTCPOriginalsVersion(); selected != 0 && selected != version {
		return fmt.Errorf("packet spool already uses offline TCP originals version %d: %w", selected, packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	if h.config.PreserveFragmentOriginals || h.config.preservesLiveTCPOriginals() ||
		spool.FragmentOriginalsVersion() != 0 || spool.LiveFragmentOriginalsVersion() != 0 || spool.LiveTCPOriginalsVersion() != 0 {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if !h.IsOfflineCapture() {
		if spool.Status().RetirementRequested {
			return spool.PrepareOfflineTCPOriginals(version)
		}
		return fmt.Errorf("fragmented TCP packet spool requires finite file replay: %w", packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	config := h.config
	config.PreserveFragmentedTCPOriginals = true
	if err := ValidateOfflinePacketDelivery(config); err != nil {
		return err
	}
	if err := spool.PrepareOfflineTCPOriginals(version); err != nil {
		return err
	}
	if err := h.captureManager.RetainOfflineTCPFragmentOriginals(); err != nil {
		return err
	}
	h.config.PreserveFragmentedTCPOriginals = true
	return nil
}

func (h *Hunter) openReliablePacketStream(lifetime, setup context.Context, conn grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
	// The connection manager owns the setup deadline and zero-batch readiness
	// probe. The stream itself belongs to the long-lived generation context.
	source := pipeline.SourceLiveCapture
	if h.captureManager != nil && h.captureManager.IsOffline() {
		source = pipeline.SourcePCAPReplay
	}
	return packetforwarding.OpenWithOptions(lifetime, conn, h.packetSpool, h.packetReceiptVerifier, source, h.packetDelivery, packetforwarding.OpenOptions{ForwardingPayloadPool: h.forwardingPayloadPool, SendAllowed: h.shutdownPublicationAllowed, HoldingRegistry: h.statsCollector.HoldingRegistry()})
}

func (h *Hunter) reliablePacketStreamFactory() func(context.Context, context.Context, grpc.ClientConnInterface) (data.DataService_StreamPacketsClient, error) {
	if h.packetSpool == nil {
		return nil
	}
	return h.openReliablePacketStream
}

func (h *Hunter) retainPacketBatch(batch *pipeline.PacketBatch) error {
	if decision := h.packetDestinationProductionDecision(); decision != packetProductionAllowed {
		switch decision {
		case packetProductionDestinationRefused:
			h.recordRawDestinationRefusal(batch)
		case packetProductionShutdown:
			// The producer has already removed failures of final selection.
			if batch != nil && h.statsCollector != nil {
				h.statsCollector.RecordUnassignedShutdownDiscard(uint64(len(batch.Packets)))
			}
		}
		return h.terminalError()
	}
	return h.retainAdmittedPacketBatch(batch)
}

// retainAdmittedPacketBatch owns storage errors after local production admission.
// Storage still enforces its atomic destination gate before assigning identity.
func (h *Hunter) retainAdmittedPacketBatch(batch *pipeline.PacketBatch) error {
	if h.config.preservesLiveFragmentOriginals() && h.packetSpool.LiveFragmentOriginalsVersion() == packetwire.LiveFragmentOriginalsVersion {
		return h.retainRawPacketBatch(batch, grpcadapter.ToPacketBatchWithLiveFragmentOriginals)
	}
	if h.config.preservesLiveTCPOriginals() {
		version := h.packetSpool.LiveTCPOriginalsVersion()
		if version == packetwire.LiveTCPOriginalsVersion || version == packetwire.LiveTCPFragmentOriginalsVersion {
			return h.retainRawPacketBatch(batch, func(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
				return grpcadapter.ToPacketBatchWithLiveTCPOriginalsForVersion(batch, version)
			})
		}
	}
	if h.IsOfflineCapture() && h.config.PreserveFragmentOriginals && h.packetSpool.FragmentOriginalsVersion() == packetwire.FragmentOriginalsVersion {
		return h.retainRawPacketBatch(batch, func(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
			return grpcadapter.ToPacketBatchWithOfflineFragmentViews(batch, packetwire.FragmentViewRecipeVersion)
		})
	}
	if h.PreserveTCPOriginals() {
		version := h.packetSpool.OfflineTCPOriginalsVersion()
		if version == packetwire.OfflineTCPOriginalsVersion || version == packetwire.OfflineTCPFragmentOriginalsVersion {
			return h.retainRawPacketBatch(batch, func(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
				return grpcadapter.ToPacketBatchWithOfflineTCPOriginalsForVersion(batch, version)
			})
		}
	}
	encode := grpcadapter.ToPacketBatch
	if h.packetSpool.OfflineProvenanceVersion() == packetwire.OfflineProvenanceVersion {
		encode = grpcadapter.ToPacketBatchWithOfflineProvenance
	}
	// Preserve supplied file facts even when an embedding caller has not
	// prepared storage. The spool then refuses the representation atomically;
	// legacy encoding must never silently strip it.
	for _, envelope := range batch.Packets {
		if envelope == nil {
			continue
		}
		if len(envelope.TCPOriginals) != 0 || len(envelope.TCPOriginalOrdinals) != 0 || len(envelope.TCPOriginalFragmentCompletions) != 0 || envelope.LiveTCPProvenance != nil {
			cause := packetwire.ErrOfflineTCPOriginalsUnsupported
			if envelope.LiveTCPProvenance != nil {
				cause = packetwire.ErrLiveTCPOriginalsUnsupported
			}
			err := fmt.Errorf("encode retained raw packet batch: %w", cause)
			h.failTerminal(err)
			return err
		}
		if envelope.FragmentOriginals != nil {
			cause := packetwire.ErrFragmentOriginalsUnsupported
			if envelope.FragmentOriginals.PhysicalPolicyGeneration() != 0 {
				cause = packetwire.ErrLiveFragmentOriginalsUnsupported
			}
			err := fmt.Errorf("encode retained raw packet batch: %w", cause)
			h.failTerminal(err)
			return err
		}
		if envelope.Source.PacketProvenance != nil || envelope.Source.OfflineRepresentation != 0 {
			encode = grpcadapter.ToPacketBatchWithOfflineProvenance
		}
	}
	return h.retainRawPacketBatch(batch, encode)
}

func (h *Hunter) retainRawPacketBatch(batch *pipeline.PacketBatch, encode func(*pipeline.PacketBatch) (*data.PacketBatch, error)) error {
	wire, err := encode(batch)
	if err != nil {
		h.failTerminal(fmt.Errorf("encode retained raw packet batch: %w", err))
		return err
	}
	result, err := h.packetSpool.Enqueue(wire)
	if errors.Is(err, packetspool.ErrDestinationBlocked) {
		h.recordRawDestinationRefusal(batch)
		return nil
	}
	if err != nil && !result.Committed {
		// An unaccounted/uncertain storage failure stops production. Enforcing a
		// configured retention policy returns a committed drop/loss record.
		h.failTerminal(fmt.Errorf("retain raw packet batch: %w", err))
		logger.Error("Raw packet retention fault; stopping hunter", "error", err)
	}
	if result.Committed && result.Dropped {
		h.statsCollector.IncrementDropped(uint64(len(batch.Packets)))
	}
	return err
}

func (h *Hunter) recordRawDestinationRefusal(batch *pipeline.PacketBatch) {
	if batch != nil && h.statsCollector != nil {
		h.statsCollector.RecordRawDestinationRefusedPacketProducts(uint64(len(batch.Packets)))
	}
}

func (h *Hunter) startReliablePacketProducer() error {
	if h.packetSpool == nil {
		return nil
	}
	producer, err := h.newReliablePacketProducer()
	if err != nil {
		return err
	}
	h.installReliablePacketProducer(producer)
	h.launchReliablePacketProducer(producer)
	h.startPacketAuthorityWatcher()
	return nil
}

func (h *Hunter) newReliablePacketProducer() (*forwarding.Manager, error) {
	config := h.packetForwardingConfig()
	config.BatchSink = h.retainPacketBatch
	producer, err := forwarding.NewChecked(config, h.statsCollector, h.captureManager, h.ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("construct reliable packet producer: %w", err)
	}
	h.configurePacketProcessor(producer)
	return producer, nil
}

func (h *Hunter) reliablePacketProducer() *forwarding.Manager {
	h.packetProducerMu.RLock()
	defer h.packetProducerMu.RUnlock()
	return h.packetProducer
}

func (h *Hunter) installReliablePacketProducer(producer *forwarding.Manager) {
	h.packetProducerMu.Lock()
	h.packetProducer = producer
	h.packetProducerMu.Unlock()
}

func (h *Hunter) launchReliablePacketProducer(producer *forwarding.Manager) {
	h.wg.Add(1)
	go producer.ForwardPackets(&h.wg)
}

func (h *Hunter) startPacketAuthorityWatcher() {
	if h.config.FilterPolicy.Owner == "li" {
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-h.ctx.Done():
					return
				case <-ticker.C:
				}
				quiesceCtx, cancel := context.WithTimeout(h.ctx, h.config.Failover.AttemptTimeout)
				h.packetProducerMu.RLock()
				producer := h.packetProducer
				var err error
				if producer != nil {
					select {
					case <-producer.ProductionDone():
						// The joined pass cannot admit new work. The successor
						// still checks the original authority before activation.
					default:
						err = producer.WithCaptureBoundary(func() error { return h.filterManager.QuiesceExpiredPolicy(quiesceCtx) })
						if errors.Is(err, forwarding.ErrCaptureProvenance) {
							select {
							case <-producer.ProductionDone():
								err = nil
							default:
							}
						}
					}
				}
				h.packetProducerMu.RUnlock()
				cancel()
				if err != nil {
					h.failPolicyBoundary(fmt.Errorf("stop expired capture policy: %w", err))
					if h.hasTerminalFault() {
						logger.Error("Unable to stop expired capture policy", "error", err)
					}
					return
				}
			}
		}()
	}
}

func (h *Hunter) closeReliablePackets() {
	if producer := h.reliablePacketProducer(); producer != nil {
		if err := producer.CloseForShutdown(); err != nil {
			h.failPolicyBoundary(h.recordShutdownCleanupError(fmt.Errorf("close raw packet producer: %w", err)))
			logger.Error("Close raw packet producer", "error", err)
		}
	}
	if h.packetSpool != nil {
		if err := h.packetSpool.Close(); err != nil {
			h.failTerminal(h.recordShutdownCleanupError(fmt.Errorf("close raw packet spool: %w", err)))
			logger.Error("Close raw packet spool", "error", err)
		}
	}
}

// Close releases persistent ownership after construction or a completed run.
// An active run returns ErrHunterRunning without touching its resources. Callers
// must cancel and join Start before retrying. Concurrent closes share one result.
func (h *Hunter) Close() error {
	return h.closeWhenIdle(h.closeResources)
}

func (h *Hunter) closeResources() error {
	h.CancelAcceptedWork()
	h.closeOwnedHTTPProcessor()
	err := errors.Join(h.CloseCaptureProtocolPass(), h.closeMediaRules())
	if producer := h.reliablePacketProducer(); producer != nil {
		err = errors.Join(err, producer.CloseForShutdown())
	}
	h.closeForwardingPayloads()
	h.closeRADIUSCapture()
	if h.packetSpool != nil {
		err = errors.Join(err, h.packetSpool.Close())
	}
	if h.filterManager != nil {
		err = errors.Join(err, h.filterManager.CloseSharedPolicy())
	}
	return err
}

func (h *Hunter) forwardingProductionDecision() forwarding.ProductionDecision {
	switch h.packetDestinationProductionDecision() {
	case packetProductionAllowed:
		return forwarding.ProductionAdmitted
	case packetProductionShutdown:
		return forwarding.ProductionShutdown
	case packetProductionDestinationRefused:
		return forwarding.ProductionDestinationRefused
	default:
		return forwarding.ProductionRefused
	}
}

func (h *Hunter) packetForwardingConfig() forwarding.Config {
	liveFragments := h.config.preservesLiveFragmentOriginals()
	liveTCP := h.config.preservesLiveTCPOriginals()
	var fragmentPolicyCurrent func(uint64) bool
	if (liveFragments || liveTCP) && h.captureManager != nil {
		fragmentPolicyCurrent = h.captureManager.LiveFragmentPolicyCurrent
	}
	return forwarding.Config{PreparedBatchStaging: h.preparedBatchStaging, PreserveTCPOriginals: h.PreserveTCPOriginals(), PreserveFragmentedTCPOriginals: h.PreserveFragmentedTCPOriginals(), PreserveLiveTCPOriginals: liveTCP, PreserveFragmentOriginals: h.config.PreserveFragmentOriginals && !liveFragments, PreserveLiveFragmentOriginals: liveFragments, LiveFragmentPolicyCurrent: fragmentPolicyCurrent, CapturePolicyState: h.packetCapturePolicy, ShutdownCutoff: h.shutdownPublicationEnded, ProductionDecision: h.forwardingProductionDecision, ForwardingPayloadPool: h.forwardingPayloadPool, ValidateRemoteSignalling: h.remoteSignallingSelectionCurrent, ValidateRemoteMedia: h.remoteMediaSelectionCurrent, SignallingSelectionToken: h.signallingSelectionToken, FinishCapture: h.finishCaptureProtocols, ReplayObservationFailed: h.failPolicyBoundary, CaptureRADIUSProcessor: h.radiusProcessor, SlowSendInterval: h.config.SlowInterval, SendTimeout: h.config.SendTimeout, AdmissionLimiter: h.packetPacer, LearnedCapture: h.learnedCaptureEnvelope, ObservationDomain: h.captureObservationDomain, ValidateCaptureSelection: h.captureSelectionAllowed, RequireCaptureProvenance: h.config.FilterPolicy.Owner == "li", RADIUSPorts: h.config.RADIUSPorts, RADIUSScope: h.config.RADIUSScope, RADIUSOnly: h.config.RADIUSOnly, RADIUSCorrelation: h.config.RADIUSCorrelation, RADIUSMatcher: h.config.RADIUSMatcher, HunterID: h.config.HunterID, BatchSize: h.config.BatchSize, BatchTimeout: h.config.BatchTimeout, BufferSize: h.config.BufferSize, DiskBufferEnabled: h.config.DiskBufferEnabled, DiskBufferDir: h.config.DiskBufferDir, DiskBufferMaxSize: h.config.DiskBufferMaxSize, IncludeHTTPHeaders: h.config.IncludeHTTPHeaders, CaptureAllowed: h.filterManager.CaptureAllowed, InitialCapturePolicy: h.filterManager.EffectiveCapturePolicy()}
}

// ApplyCaptureSnapshotWithHistoricalReplay preserves the event producer boundary
// when a reconnect installs changed signed capture/selection authority.
func (h *Hunter) ApplyCaptureSnapshotWithHistoricalReplay(encoded []byte, apply func() error, startReplay func() error) error {
	if h.config.ForwardMode == "events" {
		return h.ApplyPolicyChangeWithHistoricalReplay(apply, startReplay)
	}
	return h.ApplyCaptureSnapshot(encoded, apply)
}

// ApplyCaptureSnapshot keeps signed authority changes on the same boundary as
// packet matching and retained raw batches; control reconnection stays separate.
func (h *Hunter) ApplyCaptureSnapshot(encoded []byte, apply func() error) error {
	if apply == nil {
		return nil
	}
	apply = h.fencePublishedPolicyFailure(apply)
	if h.captureManager != nil && h.captureManager.IsOffline() {
		h.finitePolicyMu.Lock()
		defer h.finitePolicyMu.Unlock()
		if err := h.refuseFinitePolicyReplacement(); err != nil {
			return err
		}
		var err error
		err = h.withPolicyProducer(func(_ context.Context, producer *forwarding.Manager) error {
			return producer.ApplyCapturePolicy(encoded, apply)
		}, apply)
		if err != nil {
			h.failPolicyBoundary(err)
		}
		return err
	}
	if h.config.ForwardMode == "events" {
		return h.ApplyPolicyChangeWithHistoricalReplay(apply, nil)
	}
	return h.withPolicyProducer(func(ctx context.Context, producer *forwarding.Manager) error {
		if err := h.drainRawPolicySource(ctx); err != nil {
			return err
		}
		return producer.ApplyCapturePolicy(encoded, apply)
	}, apply)
}

func (h *Hunter) configurePacketProcessor(manager *forwarding.Manager) {
	if h.packetProcessor != nil {
		manager.SetPacketProcessor(h.packetProcessor)
	}
	if h.applicationFilter != nil {
		manager.SetApplicationFilter(h.applicationFilter)
	}
	if h.dnsProcessor != nil {
		manager.SetDNSMetadataProvider(h.dnsProcessor)
	}
}

func (h *Hunter) reliableSenderConfig(stream data.DataService_StreamPacketsClient) (forwarding.Config, error) {
	transport, ok := stream.(*packetforwarding.Stream)
	if !ok {
		return forwarding.Config{}, fmt.Errorf("reliable raw stream adapter missing")
	}
	config := h.packetForwardingConfig()
	config.ExternalProducer = true
	// The reliable sender reads only already assigned records.
	config.PreserveTCPOriginals = false
	config.PreserveFragmentedTCPOriginals = false
	config.PreserveLiveTCPOriginals = false
	timeout := h.config.SendTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	config.DurableSendNext = func(ctx context.Context, _ data.DataService_StreamPacketsClient, wait func(context.Context) error) (uint64, error) {
		return transport.SendNext(ctx, wait, timeout)
	}
	return config, nil
}

func (h *Hunter) rawPacketStatus() *management.RawPacketStatus {
	status := &management.RawPacketStatus{
		Profile: h.config.Packets.DeliveryProfile, PolicyRevision: h.filterManager.PolicyRevision(),
		SpoolStateReported: proto.Bool(false), OldestAgeState: string(packetspool.OldestAgeUnavailable),
	}
	if h.packetSpool == nil {
		return status
	}
	var spool packetspool.Status
	if h.packetDelivery != nil {
		spool, status.Delivery = h.packetDelivery.SnapshotWithSpool()
	} else {
		spool = h.packetSpool.Status()
	}
	status.SpoolStateReported = proto.Bool(true)
	status.OldestAgeState = string(spool.OldestAgeState)
	status.LastSequence = spool.LastSequence
	status.PendingLossRanges = uint64(spool.PendingLosses)
	status.DurabilityUncertain = spool.DurabilityUncertain
	status.CleanupFault = spool.CleanupError != ""
	status.Closed = spool.Closed
	status.AckScope = spool.Identity.AckScope
	status.DestinationId = spool.Identity.DestinationID
	status.ProducerSessionId = spool.Identity.SessionID
	status.QueuedRecords = uint64(spool.PendingRecords)
	status.QueuedBytes = spool.LogicalBytes
	if spool.OldestAgeState == packetspool.OldestAgeKnown {
		status.OldestAgeNs = int64(spool.OldestAge)
	}
	status.AckedSequence = spool.AckedSequence
	status.Replayed = h.packetReplay.Load()
	status.Dropped = spool.DroppedRecords
	if losses := spool.LossProducts; losses != nil {
		status.SpoolLosses = &management.RawPacketSpoolLossCounters{
			Version: 1, CounterEpoch: losses.CounterEpoch, UnmeasuredRecords: losses.UnmeasuredRecords,
			OversizedPacketProducts: losses.Oversized, ExhaustedPacketProducts: losses.Exhausted,
			ExpiredPacketProducts: losses.Expired, PurgedPacketProducts: losses.Purged,
			OversizedSaturated: losses.OversizedSaturated, ExhaustedSaturated: losses.ExhaustedSaturated,
			ExpiredSaturated: losses.ExpiredSaturated, PurgedSaturated: losses.PurgedSaturated,
		}
	}
	return status
}

// waitReliablePacketProduction joins the finite producer, then freezes the last
// committed sequence. Source completion alone does not imply a sealed batch.
func (h *Hunter) waitReliablePacketProduction(ctx context.Context) (uint64, error) {
	producer := h.reliablePacketProducer()
	if producer == nil || h.packetSpool == nil {
		return 0, errors.New("reliable packet producer is not configured")
	}
	select {
	case <-producer.ProductionDone():
	case <-ctx.Done():
		if err := h.terminalError(); err != nil {
			return 0, err
		}
		return 0, ctx.Err()
	}
	if err := h.terminalError(); err != nil {
		return 0, err
	}
	status := h.packetSpool.Status()
	if err := reliablePacketCompletionError(status); err != nil {
		return 0, err
	}
	return status.LastSequence, nil
}

// waitReliablePacketDelivery keeps transport alive until verified custody and
// confirmed exact loss coverage have retired the sealed finite production tail.
// It never treats transmission, queue removal or local policy loss as receipt.
func (h *Hunter) waitReliablePacketDelivery(ctx context.Context, target uint64) error {
	if h.packetSpool == nil {
		return errors.New("reliable packet spool is not configured")
	}
	identity := h.packetSpool.Identity()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := h.terminalError(); err != nil {
			return err
		}
		status := h.packetSpool.Status()
		if status.Identity != identity {
			return packetspool.ErrIdentity
		}
		if err := reliablePacketCompletionError(status); err != nil {
			return err
		}
		if status.LastSequence != target {
			return errors.New("reliable packet production changed after final seal")
		}
		if status.AckedSequence >= target && status.PendingRecords == 0 && status.PendingLosses == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			if err := h.terminalError(); err != nil {
				return err
			}
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func reliablePacketCompletionError(status packetspool.Status) error {
	if status.DurabilityUncertain {
		return packetspool.ErrUncertain
	}
	if status.Closed {
		return packetspool.ErrClosed
	}
	if status.CleanupError != "" {
		return packetspool.ErrCleanup
	}
	return nil
}

// waitReliablePacketRetirement seals only a joined finite producer. Ordinary
// custody delivery remains usable by callers that do not own protocol EOF.
func (h *Hunter) waitReliablePacketRetirement(ctx context.Context, target uint64) error {
	if h.packetSpool == nil {
		return errors.New("reliable packet spool is not configured")
	}
	identity := h.packetSpool.Identity()
	seal := func() error { return h.packetSpool.SealForRetirement(ctx, identity, target) }
	var sealErr error
	if h.connectionManager != nil {
		sealErr = h.connectionManager.WithPacketRetirementSeal(ctx, seal)
	} else {
		sealErr = seal()
	}
	if err := sealErr; err != nil {
		return fmt.Errorf("seal finite packet retirement: %w", err)
	}
	if err := h.waitReliablePacketDelivery(ctx, target); err != nil {
		return err
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := h.terminalError(); err != nil {
			return err
		}
		status := h.packetSpool.Status()
		if status.Identity != identity || status.LastSequence != target {
			return packetspool.ErrIdentity
		}
		if err := reliablePacketCompletionError(status); err != nil {
			return err
		}
		if status.RetirementConfirmed {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// retainedOutputCapture validates passive policy configuration without binding
// it to a source. This lifetime can only deliver already committed packet bytes;
// installing selector state cannot start input or change their captured proofs.
type retainedOutputCapture struct{}

func (retainedOutputCapture) Restart([]*management.Filter) error             { return nil }
func (retainedOutputCapture) ApplyInitialFilters([]*management.Filter) error { return nil }
