//go:build processor || tap || all

// Package processor - gRPC Service Handlers
//
// This file contains all gRPC service method implementations for the processor:
//
// Data Service (3 methods):
//   - StreamPackets()              - Hunter packet ingestion (bidirectional streaming)
//   - SubscribePackets()           - TUI client packet subscription (server streaming)
//   - SubscribeCorrelatedCalls()   - B2BUA call correlation updates (server streaming)
//
// Management Service - Hunter Management (4 methods):
//   - RegisterHunter()             - Hunter registration with processor
//   - Heartbeat()                  - Hunter heartbeat and keepalive
//   - GetHunterStatus()            - Query hunter connection status
//   - ListAvailableHunters()       - List all connected hunters
//
// Management Service - Filter Management (7 methods):
//   - GetFilters()                 - Get current processor filters
//   - SubscribeFilters()           - Subscribe to filter updates
//   - UpdateFilter()               - Update a filter
//   - DeleteFilter()               - Delete a filter
//   - UpdateFilterOnProcessor()    - Propagate filter update to processor hierarchy
//   - DeleteFilterOnProcessor()    - Propagate filter deletion to processor hierarchy
//   - GetFiltersFromProcessor()    - Query filters from processor hierarchy
//
// Management Service - Processor Hierarchy (4 methods):
//   - RegisterProcessor()          - Register downstream processor
//   - GetTopology()                - Get processor hierarchy topology
//   - SubscribeTopology()          - Subscribe to topology updates
//   - RequestAuthToken()           - Request authentication token for proxy mode
//
// Helper Functions:
//   - buildTLSCredentials()        - Build gRPC TLS credentials from config
//   - convertChainErrorToStatus()  - Convert proxy chain errors to gRPC status
//   - correlatedCallToProto()      - Convert internal B2BUA call to protobuf
//   - Audit logging helpers        - Log management operations for security audit trail
package processor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/proxy"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/endorses/lippycat/internal/pkg/tlsutil"
	"github.com/endorses/lippycat/internal/pkg/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// StreamPackets handles packet streaming from hunters (Data Service)
func (p *Processor) StreamPackets(stream data.DataService_StreamPacketsServer) error {
	var detectionOwner string
	ctx := stream.Context()
	versioned := streamregistration.Packet.Presented(ctx)
	var hunterID string // Track which hunter this stream belongs to
	var forwardingContract *hunter.PacketStreamContract
	var learnedEvidenceVersions []uint32
	var liveFragments uint32
	var liveTCPOriginals uint32
	var liveBits uint32
	var liveRelay upstream.LiveFragmentRelay
	liveCtx := ctx
	first := true
	recv, send := stream.Recv, stream.Send

	defer func() {
		if hunterID != "" {
			logger.Info("Packet stream closed", "hunter_id", hunterID)
		}
	}()

	for {
		batch, err := recv()
		receivedAt := time.Now()
		if err != nil {
			logger.Debug("Stream ended", "error", err, "hunter_id", hunterID)
			if liveRelay != nil && liveCtx.Err() != nil {
				return livePacketRelayError(liveCtx, err)
			}
			return err
		}
		if batch == nil {
			return status.Error(codes.InvalidArgument, "packet batch is required")
		}

		if p.filterProcessingBlocked() {
			return status.Error(codes.Unavailable, "filter policy is faulted; packet processing blocked")
		}

		// Pin the stream to the exact packet-mode registration selected during
		// negotiation. Re-registration invalidates the old stream so a producer
		// can never send packets and events under one accepted contract.
		if hunterID == "" {
			hunterID = batch.HunterId
			forwardingContract, err = p.hunterManager.PinPacketOpen(ctx, hunterID, lossPeerFingerprint(ctx))
			if err != nil {
				return err
			}
			liveFragments = forwardingContract.LiveFragmentOriginalsVersion()
			liveTCPOriginals = forwardingContract.LiveTCPOriginalsVersion()
			if forwardingContract.ReliableLiveFragmentCapture() {
				return status.Error(codes.FailedPrecondition, "registered reliable live physical fragments require a durable packet stream")
			}
			if forwardingContract.ReliableOfflineTCPOriginals() {
				return status.Error(codes.FailedPrecondition, "registered reliable TCP SIP originals require a durable packet stream")
			}
			if forwardingContract.ReliableLiveTCPCapture() {
				return status.Error(codes.FailedPrecondition, "registered reliable live TCP SIP originals require a durable packet stream")
			}
			if liveFragments != 0 && (!versioned || !radiusStreamSourceTrusted(ctx, hunterID)) {
				return status.Error(codes.Unauthenticated, "live physical fragments require the verified packet registration peer")
			}
			if liveFragments != 0 && !p.supportsBestEffortLiveFragmentRoute() {
				return status.Error(codes.FailedPrecondition, packetwire.ErrLiveFragmentOriginalsUnsupported.Error())
			}
			if liveTCPOriginals != 0 {
				if !versioned || !radiusStreamSourceTrusted(ctx, hunterID) {
					return status.Error(codes.Unauthenticated, "live TCP SIP originals require the verified packet registration peer")
				}
				if !p.supportsBestEffortLiveTCPVersion(liveTCPOriginals) {
					return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
				}
			}
			if liveFragments == 0 && liveTCPOriginals == 0 && radiusStreamSourceTrusted(ctx, hunterID) {
				learnedEvidenceVersions = p.acceptLearnedEvidenceVersions(batch.LearnedEvidenceVersions)
			}
			logger.Info("Packet stream started", "hunter_id", hunterID)
		} else if batch.HunterId != hunterID {
			return status.Error(codes.InvalidArgument, "packet stream hunter ID changed")
		} else if !p.hunterManager.ValidatePacketStream(hunterID, forwardingContract) {
			return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "packet stream registration was replaced")
		}

		replayIdentity, replayOpen, err := packetwire.ParseBestEffortReplayOpen(batch)
		if err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if replayOpen {
			if !first {
				return status.Error(codes.FailedPrecondition, "replay must be selected at packet stream open")
			}
			if !radiusStreamSourceTrusted(stream.Context(), hunterID) {
				return status.Error(codes.Unauthenticated, "best-effort replay source must match verified client certificate")
			}
			if liveFragments != 0 {
				return status.Error(codes.FailedPrecondition, "live physical fragment registration cannot open file replay")
			}
			if liveTCPOriginals != 0 {
				return status.Error(codes.FailedPrecondition, "live TCP SIP original registration cannot open file replay")
			}
			if forwardingContract.OfflineProvenanceVersion() != packetwire.OfflineProvenanceVersion || forwardingContract.PacketViewProfile() != packetwire.OriginalPacketViewProfile {
				return status.Error(codes.FailedPrecondition, "best-effort replay requires registered offline provenance and original packet views")
			}
			if forwardingContract.OfflineTCPOriginalsVersion() == packetwire.OfflineTCPFragmentOriginalsVersion && forwardingContract.ReliableOfflineTCPOriginals() {
				return status.Error(codes.FailedPrecondition, "registered fragmented TCP originals require a reliable replay stream")
			}
			if version := forwardingContract.OfflineTCPOriginalsVersion(); version != 0 && !p.supportsOfflineTCPReplayVersion(version) {
				return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
			}
			if p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents() {
				open := &data.BestEffortReplayRelayOpen{
					Origin: hunterID, ProducerSessionId: replayIdentity.ProducerSessionID, CaptureEpoch: replayIdentity.CaptureEpoch,
					OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, FragmentOriginalsVersion: forwardingContract.FragmentOriginalsVersion(), FragmentViewRecipeVersion: forwardingContract.FragmentViewRecipeVersion(),
					OfflineTcpOriginalsVersion: forwardingContract.OfflineTCPOriginalsVersion(),
				}
				return relayBestEffortReplay(p, stream, open, forwardingContract.RawLinkTypeBits(), forwardingContract.RawLinkTypeOffer(), forwardingContract.Retired(), func(b *data.PacketBatch) (*data.PacketBatch, error) { return b, nil }, func(b *data.PacketBatch, receivedAt time.Time) error {
					if err := p.hunterManager.RecordPacketReceipt(ctx, hunterID, forwardingContract, 0); err != nil {
						return replayRegistrationError(ctx, err)
					}
					reportPacketBatchError(p.hunterManager.RecordPacketBatchReport(ctx, hunterID, forwardingContract, batchreport.New(b, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, hunterID, receivedAt, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, nil), receivedAt))
					return nil
				})
			}
			return p.streamBestEffortReplay(stream, hunterID, forwardingContract, replayIdentity)
		}
		if forwardingContract.OfflineTCPOriginalsVersion() != 0 {
			return status.Error(codes.FailedPrecondition, "registered TCP SIP originals require a finite replay stream")
		}

		if versioned && first {
			if liveTCPOriginals != 0 && len(batch.LearnedEvidenceVersions) != 0 {
				return status.Error(codes.FailedPrecondition, "live TCP SIP original streams do not negotiate learned evidence")
			}
			probe := &data.PacketBatch{HunterId: hunterID, LearnedEvidenceVersions: batch.LearnedEvidenceVersions}
			if !proto.Equal(batch, probe) {
				return status.Error(codes.InvalidArgument, "versioned packet stream requires a payload-free readiness open")
			}
			liveBits = forwardingContract.RawLinkTypeBits()
			if liveFragments != 0 || liveTCPOriginals != 0 {
				var closeRelay func()
				liveRelay, liveCtx, closeRelay, err = p.openLivePacketRelay(ctx, hunterID, forwardingContract.Retired(), liveTCPOriginals)
				if err != nil {
					return err
				}
				defer closeRelay()
				if liveRelay != nil {
					liveBits, err = packetwire.NegotiateLinkTypeBits(liveBits, liveRelay.RawLinkTypeBits())
					if err != nil {
						return status.Error(codes.FailedPrecondition, err.Error())
					}
				}
				if !p.hunterManager.ValidatePacketStream(hunterID, forwardingContract) {
					return packetRegistrationRetired(ctx)
				}
			}
			ready := &data.StreamControl{
				RawLinkTypeBits:   packetwire.WireLinkTypeSelection(forwardingContract.RawLinkTypeOffer(), liveBits),
				PacketViewProfile: forwardingContract.PacketViewProfile(), LearnedEvidenceVersions: learnedEvidenceVersions,
				LiveFragmentOriginalsVersion: liveFragments, LiveTcpOriginalsVersion: liveTCPOriginals, FlowControl: p.flowController.Determine(),
			}
			if err := confirmPacketStream(stream); err != nil {
				return err
			}
			var stop func()
			recv, send, stop = packetStreamIO(liveCtx, forwardingContract.Retired(), stream)
			defer stop()
			if err := send(ready); err != nil {
				return err
			}
			first = false
			continue
		}
		if versioned && batch.Sequence == 0 && proto.Equal(batch, &data.PacketBatch{HunterId: hunterID, LearnedEvidenceVersions: batch.LearnedEvidenceVersions}) {
			return status.Error(codes.InvalidArgument, "packet stream readiness open repeated")
		}

		bits := forwardingContract.RawLinkTypeBits()
		if liveFragments != 0 || liveTCPOriginals != 0 {
			bits = liveBits
		}
		if err := packetwire.ValidateBatchLinkTypes(batch, bits); err != nil {
			return status.Error(codes.FailedPrecondition, err.Error())
		}

		var internalBatch *source.PacketBatch
		switch {
		case liveFragments != 0:
			if liveRelay == nil && !p.supportsLiveFragmentIngress() {
				return status.Error(codes.FailedPrecondition, "best-effort live physical fragments require ordinary local packet output")
			}
			internalBatch, err = p.decodeLiveFragmentIngress(batch, bits)
			if err != nil {
				return err
			}
		case liveTCPOriginals != 0:
			if liveRelay != nil {
				err = verifyLiveTCPRelayBatchForVersion(batch, liveTCPOriginals)
			} else {
				internalBatch, err = p.decodeLiveTCPIngress(batch, liveTCPOriginals)
			}
			if err != nil {
				return err
			}
		default:
			if err := packetwire.ValidateBatchPacketViews(batch, forwardingContract.PacketViewProfile()); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
			if err := learnedwire.ValidateBatchEvidence(batch, p.acceptLearnedEvidenceVersions(learnedEvidenceVersions)); err != nil {
				return status.Errorf(codes.FailedPrecondition, "packet evidence contract: %v", err)
			}
			internalBatch, err = source.FromProtoBatchE(batch)
			if err != nil {
				return status.Errorf(codes.InvalidArgument, "invalid packet batch: %v", err)
			}
		}
		packetsReceived := len(batch.Packets)
		if internalBatch != nil {
			packetsReceived = len(internalBatch.Envelopes)
		}
		// Receipt belongs to the exact network registration, independently of
		// later processing or local replay of retained packet products.
		if err := p.hunterManager.RecordPacketReceipt(stream.Context(), hunterID, forwardingContract, uint64(packetsReceived)); err != nil {
			if errors.Is(err, hunter.ErrPacketStreamRegistration) {
				return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "packet stream registration was replaced")
			}
			return status.FromContextError(err).Err()
		}
		reportPacketBatchError(p.hunterManager.RecordPacketBatchReport(stream.Context(), hunterID, forwardingContract, batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, hunterID, receivedAt, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil), receivedAt))
		if liveRelay != nil {
			flow, err := forwardLivePacketBatch(liveCtx, liveRelay, batch)
			if err != nil {
				return err
			}
			if err := send(&data.StreamControl{AckSequence: batch.Sequence, FlowControl: flow}); err != nil {
				return livePacketRelayError(liveCtx, err)
			}
			continue
		}
		if detectionOwner == "" {
			detectionOwner = p.nextEnrichmentOwner()
		}
		internalBatch.DetectionOwner = detectionOwner
		internalBatch.RADIUSSourceTrusted = radiusStreamSourceTrusted(stream.Context(), batch.HunterId)
		internalBatch.MediaSourceTrusted = internalBatch.RADIUSSourceTrusted
		if internalBatch.HasLiveTransportFragments() {
			if err := p.processBatchChecked(internalBatch); err != nil {
				return status.Errorf(codes.FailedPrecondition, "process live physical fragment batch: %v", err)
			}
		} else if internalBatch.HasLiveTransportTCPOriginals() {
			if err := p.processBatchChecked(internalBatch); err != nil {
				return status.Errorf(codes.FailedPrecondition, "process live TCP SIP original batch: %v", err)
			}
		} else {
			p.processBatch(internalBatch)
		}
		if p.filterProcessingBlocked() {
			return status.Error(codes.Unavailable, "filter policy is faulted; packet processing blocked")
		}

		// Determine flow control state based on processor load
		flowControl := p.flowController.Determine()

		// Send acknowledgment with flow control signal
		ack := &data.StreamControl{
			AckSequence:             batch.Sequence,
			FlowControl:             flowControl,
			LearnedEvidenceVersions: append([]uint32(nil), learnedEvidenceVersions...),
		}

		if first {
			ack.RawLinkTypeBits = packetwire.WireLinkTypeSelection(forwardingContract.RawLinkTypeOffer(), forwardingContract.RawLinkTypeBits())
			ack.PacketViewProfile = forwardingContract.PacketViewProfile()
			first = false
		}

		if err := send(ack); err != nil {
			if versioned {
				return err
			}
			// Log error but don't close stream - hunter may recover
			// Closing stream would disconnect the hunter unnecessarily
			logger.Warn("Failed to send flow control acknowledgment, continuing",
				"error", err,
				"sequence", batch.Sequence,
				"hunter_id", batch.HunterId)
			// Continue processing - don't return error
		}
	}
}

// RegisterHunter registers a hunter node with the processor (Management Service).
//
// SECURITY NOTE: Hunter authentication relies on the gRPC server's TLS configuration.
//   - When TLSClientAuth=true (mutual TLS): Hunters must present valid client certificates.
//     This provides strong authentication and is REQUIRED for production deployments.
//   - When TLSClientAuth=false: Any network client can register as a hunter with any ID.
//     This is INSECURE - malicious clients can impersonate legitimate hunters.
//   - When TLSEnabled=false: All traffic is unencrypted and unauthenticated (CRITICAL risk).
//
// For production deployments, set LIPPYCAT_PRODUCTION=true to enforce mutual TLS.
func (p *Processor) RegisterHunter(ctx context.Context, req *management.HunterRegistration) (*management.RegistrationResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "hunter registration is required")
	}
	if req.HeartbeatGenerationVersion != 0 && req.HeartbeatGenerationVersion != heartbeat.Version {
		return nil, status.Error(codes.InvalidArgument, "unsupported heartbeat generation version")
	}
	hunterID := req.HunterId
	bits, err := packetwire.NegotiateLinkTypeBits(req.RawLinkTypeBits, packetwire.FullLinkTypeBits)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	profile, err := packetwire.NegotiatePacketViewProfile(req.PacketViewProfile, packetwire.OriginalPacketViewProfile)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	offline, err := packetwire.NegotiateOfflineProvenanceVersion(req.OfflineProvenanceVersion, packetwire.OfflineProvenanceVersion)
	if err != nil || offline != 0 && profile != packetwire.OriginalPacketViewProfile {
		return nil, status.Error(codes.InvalidArgument, "offline provenance requires original packet view")
	}

	mode, apiMajor, kinds, profileRevision, notice, err := p.negotiateEventForwarding(req.EventForwarding)
	if err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}

	if req.ReliableFragmentReplay && (req.FragmentOriginalsVersion == 0 || req.PacketStreamRegistrationVersion != streamregistration.Version || packetwire.ValidateReliableFragmentVersions(req.FragmentOriginalsVersion, req.FragmentViewRecipeVersion) != nil) {
		return nil, status.Error(codes.InvalidArgument, "reliable fragment replay requires both versions and a versioned packet registration")
	}
	if req.FragmentViewRecipeVersion != 0 && (req.FragmentViewRecipeVersion != packetwire.FragmentViewRecipeVersion || req.FragmentOriginalsVersion != packetwire.FragmentOriginalsVersion) {
		return nil, status.Error(codes.InvalidArgument, "fragment view recipes require version 1 physical fragment originals")
	}
	if req.FragmentOriginalsVersion != 0 {
		if req.FragmentOriginalsVersion != packetwire.FragmentOriginalsVersion || offline != packetwire.OfflineProvenanceVersion || mode != management.ForwardingMode_FORWARDING_MODE_PACKETS {
			return nil, status.Error(codes.InvalidArgument, "physical fragment originals require version 1 and the file packet profile")
		}
		if !radiusStreamSourceTrusted(ctx, hunterID) || len(lossPeerFingerprint(ctx)) == 0 {
			return nil, status.Error(codes.Unauthenticated, "physical fragment registration must match verified client certificate")
		}
		if !req.ReliableFragmentReplay && p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents() &&
			(req.PacketStreamRegistrationVersion != streamregistration.Version || !p.supportsBestEffortReplayRelay()) {
			return nil, status.Error(codes.FailedPrecondition, "best-effort physical fragment originals require a compatible versioned replay relay")
		}
	}

	logger.Info("Hunter registration request",
		"hunter_id", hunterID,
		"hostname", req.Hostname,
		"interfaces", req.Interfaces,
		"capabilities", req.Capabilities)

	lossVersion, lossGeneration, lossErr := p.negotiateLossReports(ctx, hunterID, req.EventForwarding, mode)
	if lossErr != nil {
		return nil, lossErr
	}
	packetVersion, packetGeneration, err := streamregistration.Packet.Negotiate(req.GetPacketStreamRegistrationVersion(), mode == management.ForwardingMode_FORWARDING_MODE_PACKETS)
	if err != nil {
		return nil, err
	}
	if err := p.checkLiveFragmentRegistration(ctx, req, packetVersion, profile, offline); err != nil {
		return nil, err
	}
	if err := p.checkOfflineTCPRegistration(ctx, req, packetVersion, offline, mode); err != nil {
		return nil, err
	}
	if err := p.checkLiveTCPRegistration(ctx, req, packetVersion, profile, offline, mode); err != nil {
		return nil, err
	}
	streamVersion, streamGeneration, err := eventregistration.Negotiate(req.EventForwarding.GetEventStreamRegistrationVersion(), mode == management.ForwardingMode_FORWARDING_MODE_EVENTS)
	if err != nil {
		return nil, err
	}
	subscriptionVersion, subscriptionGeneration, err := filterregistration.Negotiate(req.FilterSubscriptionVersion)
	if err != nil {
		return nil, err
	}
	// Register hunter with manager
	registered, isReconnect, err := p.hunterManager.RegisterContext(ctx, hunterID, req.Hostname, req.Interfaces, req.Capabilities, hunter.ForwardingContract{
		HeartbeatGenerationVersion:   req.HeartbeatGenerationVersion,
		FilterSubscriptionGeneration: subscriptionGeneration,
		LossReportVersion:            lossVersion, LossReportGeneration: lossGeneration, LossReportPeerFingerprint: lossPeerFingerprint(ctx),
		PacketStreamGeneration:  packetGeneration,
		EventStreamGeneration:   streamGeneration,
		Mode:                    mode,
		EventAPIMajor:           apiMajor,
		EventKinds:              kinds,
		SemanticProfileRevision: profileRevision,
		RawLinkTypeBits:         bits, RawLinkTypeOffer: req.RawLinkTypeBits, PacketViewProfile: profile, OfflineProvenanceVersion: offline,
		FragmentOriginalsVersion:     req.FragmentOriginalsVersion,
		FragmentViewRecipeVersion:    req.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion: req.LiveFragmentOriginalsVersion,
		OfflineTCPOriginalsVersion:   req.OfflineTcpOriginalsVersion,
		ReliableOfflineTCPOriginals:  req.ReliableOfflineTcpOriginals,
		LiveTCPOriginalsVersion:      req.LiveTcpOriginalsVersion,
		ReliableLiveTCPCapture:       req.ReliableLiveTcpCapture,
		ReliableLiveFragmentCapture:  req.ReliableLiveFragmentCapture,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, status.FromContextError(err).Err()
		}
		if err == hunter.ErrMaxHuntersReached {
			logger.Warn("Max hunters limit reached", "limit", p.config.MaxHunters)
			return nil, status.Errorf(codes.ResourceExhausted,
				"maximum number of hunters reached: limit %d", p.config.MaxHunters)
		}
		return nil, status.Errorf(codes.Internal, "failed to register hunter: %v", err)
	}

	logger.Info("Hunter registered successfully", "hunter_id", hunterID, "reconnect", isReconnect)

	// Get applicable filters for this hunter
	filters := p.filterManager.GetForHunter(hunterID)

	return &management.RegistrationResponse{
		FilterSubscriptionVersion: subscriptionVersion, FilterSubscriptionGeneration: subscriptionGeneration,
		PacketStreamRegistrationVersion: packetVersion,
		PacketStreamGeneration:          packetGeneration,
		EventStreamRegistrationVersion:  streamVersion, EventStreamGeneration: streamGeneration,
		LossReportVersion: lossVersion, LossReportGeneration: lossGeneration,
		HeartbeatGenerationVersion: registered.HeartbeatGenerationVersion(),
		HeartbeatGeneration:        registered.HeartbeatGeneration(),
		RawLinkTypeBits:            packetwire.WireLinkTypeSelection(req.RawLinkTypeBits, bits),
		PacketViewProfile:          profile, OfflineProvenanceVersion: offline,
		FragmentOriginalsVersion:     req.FragmentOriginalsVersion,
		FragmentViewRecipeVersion:    req.FragmentViewRecipeVersion,
		LiveFragmentOriginalsVersion: req.LiveFragmentOriginalsVersion,
		OfflineTcpOriginalsVersion:   req.OfflineTcpOriginalsVersion,
		LiveTcpOriginalsVersion:      req.LiveTcpOriginalsVersion,
		Accepted:                     true,
		AssignedId:                   hunterID,
		Filters:                      filters,
		Config: &management.ProcessorConfig{
			BatchSize:            64,
			BatchTimeoutMs:       constants.ProcessorBatchTimeoutMs,
			ReconnectIntervalSec: 5,
			MaxReconnectAttempts: 0, // infinite
			ProcessorId:          p.config.ProcessorID,
		},
		AcceptedForwardingMode:          mode,
		AcceptedEventApiMajor:           apiMajor,
		AcceptedEventKinds:              kinds,
		AcceptedSemanticProfileRevision: profileRevision,
		ForwardingNotice:                notice,
	}, nil
}

const supportedEventSemanticProfile uint32 = 1

var supportedIngressEventKinds = protoadapter.SupportedKindIDs(true)

func negotiateEventForwarding(c *management.EventForwardingCapabilities, requiredKinds ...eventsv1.EventKind) (management.ForwardingMode, uint32, []int32, uint32, string, error) {
	if c == nil || c.RequestedMode == management.ForwardingMode_FORWARDING_MODE_UNSPECIFIED || c.RequestedMode == management.ForwardingMode_FORWARDING_MODE_PACKETS {
		return management.ForwardingMode_FORWARDING_MODE_PACKETS, 0, nil, 0, "", nil
	}
	if c.RequestedMode != management.ForwardingMode_FORWARDING_MODE_EVENTS {
		return 0, 0, nil, 0, "", fmt.Errorf("unsupported forwarding mode %s", c.RequestedMode)
	}
	apiOK := false
	for _, major := range c.EventApiMajors {
		apiOK = apiOK || major == 1
	}
	profileOK := c.SemanticProfileRevision == supportedEventSemanticProfile
	featuresOK := sufficientEventAnalysisFeatures(c.StatefulAnalysisFeatures)
	if !apiOK || !profileOK || !featuresOK {
		reason := fmt.Sprintf("event profile unsupported (api majors=%v semantic profile=%d stateful features=%v; require API 1/profile %d and relay or tcp_reassembly+connection_tracking+file_metadata)", c.EventApiMajors, c.SemanticProfileRevision, c.StatefulAnalysisFeatures, supportedEventSemanticProfile)
		if c.AllowPacketFallback {
			return management.ForwardingMode_FORWARDING_MODE_PACKETS, 0, nil, 0, "explicit packet fallback: " + reason, nil
		}
		return 0, 0, nil, 0, "", errors.New(reason)
	}
	supported := make(map[int32]struct{}, len(supportedIngressEventKinds))
	for _, kind := range supportedIngressEventKinds {
		supported[kind] = struct{}{}
	}
	accepted := make([]int32, 0, len(c.EventKinds))
	for _, kind := range c.EventKinds {
		if _, ok := supported[kind]; ok {
			accepted = append(accepted, kind)
		}
	}
	inventoryProduction := false
	noticeProduction := false
	sshProduction := false
	for _, feature := range c.StatefulAnalysisFeatures {
		inventoryProduction = inventoryProduction || feature == protoadapter.InventoryProductionFeature
		noticeProduction = noticeProduction || feature == protoadapter.DNSNoticeProductionFeature
		sshProduction = sshProduction || feature == protoadapter.SSHProductionFeature
	}
	for _, required := range requiredKinds {
		found := false
		for _, kind := range accepted {
			if kind == int32(required) {
				found = true
				break
			}
		}
		if (required == eventsv1.EventKind_EVENT_KIND_KNOWN_HOST || required == eventsv1.EventKind_EVENT_KIND_KNOWN_SERVICE) && !inventoryProduction {
			found = false
		}
		if required == eventsv1.EventKind_EVENT_KIND_NOTICE && !noticeProduction {
			found = false
		}
		if required == eventsv1.EventKind_EVENT_KIND_SSH && !sshProduction {
			found = false
		}
		if !found {
			reason := fmt.Sprintf("required event kind %s is unavailable from source", required)
			if c.AllowPacketFallback {
				return management.ForwardingMode_FORWARDING_MODE_PACKETS, 0, nil, 0, "explicit packet fallback: " + reason, nil
			}
			return 0, 0, nil, 0, "", errors.New(reason)
		}
	}
	if len(accepted) == 0 {
		reason := "event profile has no mutually supported event kinds"
		if c.AllowPacketFallback {
			return management.ForwardingMode_FORWARDING_MODE_PACKETS, 0, nil, 0, "explicit packet fallback: " + reason, nil
		}
		return 0, 0, nil, 0, "", errors.New(reason)
	}
	notice := ""
	if len(accepted) < len(c.EventKinds) {
		notice = "optional unsupported event kinds omitted; sender must report compatibility loss"
	}
	return management.ForwardingMode_FORWARDING_MODE_EVENTS, 1, accepted, supportedEventSemanticProfile, notice, nil
}

// Configured consumers constrain sources; codec support alone does not imply
// that inventory policy is enabled on a hunter.
func (p *Processor) negotiateEventForwarding(c *management.EventForwardingCapabilities) (management.ForwardingMode, uint32, []int32, uint32, string, error) {
	var required []eventsv1.EventKind
	if cfg := p.config.LogConfig; cfg != nil && cfg.Enabled {
		var err error
		required, err = protoadapter.RequiredKinds(cfg.Streams)
		if err != nil {
			return 0, 0, nil, 0, "", err
		}
	}
	if p.config.EventAnalysis != nil && p.config.EventAnalysis.EffectiveDNS().DetectTunneling {
		has := false
		for _, kind := range required {
			has = has || kind == eventsv1.EventKind_EVENT_KIND_NOTICE
		}
		if !has {
			required = append(required, eventsv1.EventKind_EVENT_KIND_NOTICE)
		}
	}
	// A forwarding relay's inventory_production feature promises coverage for
	// every accepted source, including event-only children which bypass local
	// packet analysis. Local policy alone cannot fill missing child events.
	// Require both inventory kinds whenever this relay makes that promise;
	// packet fallback remains viable only with enabled local inventory below.
	if p.config.UpstreamAddr != "" && p.config.UpstreamForwardMode == "events" {
		required = upstream.RequiredInventoryKinds(required, p.config.EventAnalysis != nil && p.config.EventAnalysis.Inventory.Enabled)
		required = protoadapter.RequiredSSHKinds(required, p.config.EventAnalysis != nil && p.config.EventAnalysis.EffectiveSSH().Enabled)
	}

	// A required SSH stream or relay production promise must be supplied by
	// producer evidence, or by raw input analyzed here. Disabling local SSH
	// makes raw fallback unable to satisfy that coverage requirement.
	if p.config.EventAnalysis == nil || !p.config.EventAnalysis.EffectiveSSH().Enabled {
		for _, kind := range required {
			if kind != eventsv1.EventKind_EVENT_KIND_SSH {
				continue
			}
			if c == nil || c.RequestedMode != management.ForwardingMode_FORWARDING_MODE_EVENTS {
				return 0, 0, nil, 0, "", errors.New("SSH log stream requires an SSH-producing event source or enabled local SSH policy")
			}
			if c.AllowPacketFallback {
				c = proto.Clone(c).(*management.EventForwardingCapabilities)
				c.AllowPacketFallback = false
			}
		}
	}
	if p.config.EventAnalysis == nil || !p.config.EventAnalysis.EffectiveDNS().DetectTunneling {
		for _, kind := range required {
			if kind != eventsv1.EventKind_EVENT_KIND_NOTICE {
				continue
			}
			if c == nil || c.RequestedMode != management.ForwardingMode_FORWARDING_MODE_EVENTS {
				return 0, 0, nil, 0, "", errors.New("notice log stream requires a notice-producing event source or enabled local DNS notice policy")
			}
			if c.AllowPacketFallback {
				c = proto.Clone(c).(*management.EventForwardingCapabilities)
				c.AllowPacketFallback = false
			}
		}
	}
	if p.config.EventAnalysis == nil || !p.config.EventAnalysis.Inventory.Enabled {
		needsInventory := false
		for _, kind := range required {
			needsInventory = needsInventory || kind == eventsv1.EventKind_EVENT_KIND_KNOWN_HOST || kind == eventsv1.EventKind_EVENT_KIND_KNOWN_SERVICE
		}
		if needsInventory && (c == nil || c.RequestedMode == management.ForwardingMode_FORWARDING_MODE_UNSPECIFIED || c.RequestedMode == management.ForwardingMode_FORWARDING_MODE_PACKETS) {
			return 0, 0, nil, 0, "", errors.New("inventory log streams require an inventory-producing event source or enabled local inventory policy")
		}
	}
	if c != nil && c.AllowPacketFallback && (p.config.EventAnalysis == nil || !p.config.EventAnalysis.Inventory.Enabled) {
		for _, kind := range required {
			if kind == eventsv1.EventKind_EVENT_KIND_KNOWN_HOST || kind == eventsv1.EventKind_EVENT_KIND_KNOWN_SERVICE {
				clone := proto.Clone(c).(*management.EventForwardingCapabilities)
				clone.AllowPacketFallback = false
				c = clone
				break
			}
		}
	}
	// A raw forwarding hop cannot reconstruct packets from event-only input.
	// Resolve the effective mode (including initial negotiated fallback), rather
	// than acknowledging findings that can never reach the terminal authority.
	if c != nil && c.RequestedMode == management.ForwardingMode_FORWARDING_MODE_EVENTS && p.config.UpstreamAddr != "" && !p.monitorEventMode() {
		reason := "upstream forwarding uses packets and cannot relay event-only input"
		if !c.AllowPacketFallback {
			return 0, 0, nil, 0, "", errors.New(reason + "; enable explicit packet fallback or configure event forwarding")
		}
		return management.ForwardingMode_FORWARDING_MODE_PACKETS, 0, nil, 0, "explicit packet fallback: " + reason, nil
	}
	return negotiateEventForwarding(c, required...)
}

func sufficientEventAnalysisFeatures(features []string) bool {
	set := make(map[string]struct{}, len(features))
	for _, feature := range features {
		set[feature] = struct{}{}
	}
	if _, ok := set["relay"]; ok {
		return true
	}
	for _, required := range []string{"tcp_reassembly", "connection_tracking", "file_metadata"} {
		if _, ok := set[required]; !ok {
			return false
		}
	}
	return true
}

// Heartbeat handles bidirectional heartbeat stream (Management Service)
func (p *Processor) Heartbeat(stream management.ManagementService_HeartbeatServer) error {
	logger.Debug("New heartbeat stream")
	var contract *hunter.HeartbeatStreamContract
	defer func() { p.hunterManager.ReleaseHeartbeatStream(contract) }()

	for {
		hb, err := stream.Recv()
		if err != nil {
			logger.Debug("Heartbeat stream ended", "error", err)
			return err
		}

		if err := stream.Context().Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if hb == nil {
			return status.Error(codes.InvalidArgument, "heartbeat is required")
		}
		hunterID := hb.HunterId
		if contract == nil {
			contract, err = p.hunterManager.AdmitHeartbeatStreamContext(stream.Context(), hunterID, hb.HeartbeatGeneration)
			if err != nil {
				return heartbeatRegistrationStatus(err)
			}
		}
		// Generation validation and mutation share the manager's ownership lock.
		// A replacement between admission and this report invalidates the contract.
		statsChanged, err := p.hunterManager.UpdateHeartbeatForRegistrationContext(stream.Context(), contract, hunterID, hb.HeartbeatGeneration, hb.TimestampNs, hb.Status, hb.Stats)
		if err != nil {
			return heartbeatRegistrationStatus(err)
		}

		// Statistics are optional; health reports remain valid without them.
		if hb.Stats != nil {
			logger.Debug("Heartbeat received with stats",
				"hunter_id", hunterID,
				"active_filters", hb.Stats.ActiveFilters,
				"packets_captured", hb.Stats.PacketsCaptured,
				"packets_forwarded", hb.Stats.PacketsForwarded,
				"stats_changed", statsChanged)
		} else {
			logger.Debug("Heartbeat received without statistics",
				"hunter_id", hunterID,
				"timestamp_ns", hb.TimestampNs,
				"status", hb.Status)
		}

		// Send response
		processorStats := p.statsCollector.GetProto()
		p.populateAdmissionStats(processorStats)
		resp := &management.ProcessorHeartbeat{
			TimestampNs:      hb.TimestampNs,
			Status:           management.ProcessorStatus_PROCESSOR_HEALTHY,
			HuntersConnected: processorStats.TotalHunters,
			ProcessorId:      p.config.ProcessorID,
			PcapWriter:       p.pcapWriterTelemetryProto(),
			SipRetry:         p.sipRetryTelemetryProto(),
		}

		if err := stream.Send(resp); err != nil {
			logger.Error("Failed to send heartbeat response", "error", err)
			return err
		}
	}
}

// Heartbeat binding errors never include the private registration token.
func heartbeatRegistrationStatus(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	if errors.Is(err, hunter.ErrHeartbeatStreamActive) {
		return status.Error(codes.AlreadyExists, "registration already has an active heartbeat stream")
	}
	if errors.Is(err, hunter.ErrHeartbeatRegistration) {
		return status.Error(codes.FailedPrecondition, "heartbeat requires the current registration identity")
	}
	return status.Error(codes.Internal, "heartbeat registration validation failed")
}

// GetFilters retrieves filters for a hunter (Management Service)
// If hunter_id is empty, returns all distributable filters. Administrative
// clients use GetFiltersFromProcessor to include processor-local filters.
// If hunter_id is specified, returns only filters applicable to that hunter
// after filtering by target hunters and capability compatibility.
func (p *Processor) GetFilters(ctx context.Context, req *management.FilterRequest) (*management.FilterResponse, error) {
	var filters []*management.Filter
	if req.HunterId == "" {
		// This RPC permits hunter credentials, including older peers with an
		// empty request. An omitted hunter ID must never expose local selectors.
		for _, filter := range p.filterManager.GetAll() {
			if sharedfilter.IsDistributedFilter(filter) {
				filters = append(filters, filter)
			}
		}
	} else {
		// Return filters filtered by hunter capabilities and targeting
		filters = p.filterManager.GetForHunter(req.HunterId)
	}

	return &management.FilterResponse{
		Filters: filters,
	}, nil
}

// SubscribeFilters streams filter updates to hunters (Management Service)
func (p *Processor) SubscribeFilters(req *management.FilterRequest, stream management.ManagementService_SubscribeFiltersServer) error {
	ctx := stream.Context()
	hunterID := req.GetHunterId()
	generation := req.GetFilterSubscriptionGeneration()
	logger.Debug("SubscribeFilters called", "hunter_id", hunterID, "stream_context", stream.Context().Err())
	logger.Info("Filter subscription started", "hunter_id", hunterID)

	owner, err := p.hunterManager.PinFilterSubscription(ctx, hunterID, generation, lossPeerFingerprint(ctx))
	if err != nil {
		if errors.Is(err, context.Canceled) && len(generation) == 0 {
			return nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return status.FromContextError(err).Err()
		}
		return err
	}
	filterChan, currentFilters, err := p.filterManager.SubscribeSnapshotGuarded(hunterID, owner)
	if err != nil {
		if errors.Is(err, hunter.ErrFilterSubscriptionRetired) {
			return err
		}
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			return status.FromContextError(ctx.Err()).Err()
		}
		return filterMutationStatus(err)
	}

	// Cleanup on disconnect
	defer func() {
		p.filterManager.RemoveChannel(hunterID, filterChan)
		logger.Debug("SubscribeFilters exiting", "hunter_id", hunterID, "stream_context", stream.Context().Err())
		logger.Info("Filter subscription ended", "hunter_id", hunterID)
	}()

	retired := owner.Retired()
	// A nil update requests the negotiated confirmation before any snapshot or
	// update. Only transport calls run on the worker when retirement is enabled.
	write, stop := registrationSend(ctx, retired, hunter.ErrFilterSubscriptionRetired, func(update *management.FilterUpdate) error {
		if update == nil {
			return stream.SendHeader(filterregistration.Confirmation())
		}
		return stream.Send(update)
	})
	defer stop()
	send := func(update *management.FilterUpdate) error {
		if err := owner.Check(); err != nil {
			return err
		}
		return write(update)
	}
	if retired != nil {
		if err := send(nil); err != nil {
			return err
		}
	}

	// Send current filters immediately
	if req.GetSupportsSnapshot() {
		if err := send(&management.FilterUpdate{Snapshot: true, Filters: currentFilters}); err != nil {
			return err
		}
	} else {
		for _, filter := range currentFilters {
			update := &management.FilterUpdate{
				UpdateType: management.FilterUpdateType_UPDATE_ADD,
				Filter:     filter,
			}
			if err := send(update); err != nil {
				logger.Error("Failed to send initial filter", "error", err)
				return err
			}
		}
	}
	logger.Info("Sent initial filters", "hunter_id", hunterID, "count", len(currentFilters))

	// Stream filter updates
	for {
		select {
		case <-retired:
			return hunter.ErrFilterSubscriptionRetired
		case <-ctx.Done():
			return owner.Check()
		case update, ok := <-filterChan:
			if !ok {
				return owner.Check()
			}

			logger.Debug("Sending filter update",
				"hunter_id", hunterID,
				"update_type", update.UpdateType)

			if err := send(update); err != nil {
				logger.Error("Failed to send filter update", "hunter_id", hunterID, "error", err)
				return err
			}
			logger.Debug("Filter update sent successfully", "hunter_id", hunterID, "update_type", update.UpdateType)
		}
	}
}

// GetHunterStatus retrieves status of connected hunters (Management Service)
// This includes hunters from this processor AND all downstream processors in the hierarchy.
func (p *Processor) GetHunterStatus(ctx context.Context, req *management.StatusRequest) (*management.StatusResponse, error) {
	hunters := p.hunterManager.GetAll(req.HunterId)

	connectedHunters := make([]*management.ConnectedHunter, 0, len(hunters))
	for _, h := range hunters {
		// Calculate connection duration (safe: duration won't overflow, max ~292 years)
		durationNs := time.Now().UnixNano() - h.ConnectedAt
		durationSec := uint64(durationNs / 1e9) // #nosec G115

		connectedHunters = append(connectedHunters, &management.ConnectedHunter{
			PacketReceiptCounters: processorcount.CloneReceipt(h.PacketReceiptCounters),
			HunterId:              h.ID,
			SourceStatsReported:   proto.Bool(h.StatsReported),
			Hostname:              h.Hostname,
			RemoteAddr:            h.RemoteAddr,
			Status:                h.Status,
			ConnectedDurationSec:  durationSec,
			LastHeartbeatNs:       h.LastHeartbeat,
			Stats: &management.HunterStats{
				MediaRules:                                  p.remoteMediaRuleStatus(h.ID),
				LearnedRules:                                p.remoteLearnedRuleStatus(h.ID),
				RtpEbpf:                                     p.hunterManager.AdmissionStatus(h.ID),
				PacketsCaptured:                             h.PacketsCaptured, // From hunter's heartbeat stats
				PacketsMatched:                              h.PacketsMatched,
				PacketsForwarded:                            h.PacketsForwarded,
				PacketsDropped:                              h.PacketsDropped,
				CounterEpoch:                                h.CounterEpoch,
				CountersSaturated:                           types.CloneOptionalBool(h.CountersSaturated),
				CaptureBufferRegularDrops:                   h.CaptureBufferRegularDrops,
				CaptureBufferSipDrops:                       h.CaptureBufferSIPDrops,
				CaptureBufferSipDemotions:                   h.CaptureBufferSIPDemotions,
				BatchChannelDrops:                           h.BatchChannelDrops,
				ProcessorSelection:                          h.ProcessorSelection,
				RawPackets:                                  h.RawPackets,
				EventLossStatus:                             h.EventLossStatus,
				BatchQueueRefusedPacketProducts:             h.BatchQueueRefusedPacketProducts,
				SendErrorPacketProducts:                     types.CloneOptionalUint64(h.SendErrorPacketProducts),
				ObservedCaptureBoundaryRefusedAttempts:      types.CloneOptionalUint64(h.ObservedCaptureBoundaryRefusedAttempts),
				PrequeueBoundaryRefusedPacketProducts:       types.CloneOptionalUint64(h.PrequeueBoundaryRefusedPacketProducts),
				QueuedBoundaryRefusedPacketProducts:         types.CloneOptionalUint64(h.QueuedBoundaryRefusedPacketProducts),
				NativeAnalysisLostOriginalRecords:           types.CloneOptionalUint64(h.NativeAnalysisLostOriginalRecords),
				BestEffortHandedOffPacketProducts:           types.CloneOptionalUint64(h.BestEffortHandedOffPacketProducts),
				RawDestinationRefusedPacketProducts:         types.CloneOptionalUint64(h.RawDestinationRefusedPacketProducts),
				SelectedPacketProducts:                      types.CloneOptionalUint64(h.SelectedPacketProducts),
				ShutdownDiscardedPacketProducts:             types.CloneOptionalUint64(h.ShutdownDiscardedPacketProducts),
				ManagerRetirementDiscardedPacketProducts:    types.CloneOptionalUint64(h.ManagerRetirementDiscardedPacketProducts),
				SelectionRevalidationRejectedPacketProducts: types.CloneOptionalUint64(h.SelectionRevalidationRejectedPacketProducts),
				CaptureQueueRetiredPacketProducts:           h.CaptureQueueRetiredPacketProducts,
				RetirementDiscards:                          h.RetirementDiscards,
				CaptureBufferRegularLen:                     h.CaptureBufferRegularLen,
				CaptureBufferRegularCapacity:                h.CaptureBufferRegularCapacity,
				CaptureBufferSipLen:                         h.CaptureBufferSIPLen,
				CaptureBufferSipCapacity:                    h.CaptureBufferSIPCapacity,
				CaptureBufferOutputLen:                      h.CaptureBufferOutputLen,
				CaptureBufferOutputCapacity:                 h.CaptureBufferOutputCapacity,
				BufferBytes:                                 h.BufferBytes,
				ActiveFilters:                               h.ActiveFilters,
				CpuPercent:                                  h.CpuPercent,
				CpuCapacityCores:                            h.CPUCapacityCores,
				MetricsSampleTimeNs:                         h.MetricsSampleTimeNS,
				MemoryRssBytes:                              h.MemoryRssBytes,
				MemoryLimitBytes:                            h.MemoryLimitBytes,
				MemoryRssAvailable:                          h.MemoryRSSAvailable,
				MemoryLimitState:                            h.MemoryLimitState,
				RtpOwnershipUnresolved:                      h.RTPOwnershipUnresolved,
				RtpOwnershipAmbiguous:                       h.RTPOwnershipAmbiguous,
				IdentityInheritanceSuppressed:               h.IdentityInheritanceSuppressed,
				TcpCounters:                                 processorcount.CloneMetadata(h.TcpCounters),
				TcpEstablishedIdleRetentions:                h.TcpEstablishedIdleRetentions,
				TcpPreRearmDiscardedChunks:                  h.TcpPreRearmDiscardedChunks,
				TcpRearmRejectedChunks:                      h.TcpRearmRejectedChunks,
				TcpRearmKeepaliveChunks:                     h.TcpRearmKeepaliveChunks,
				TcpOrphanControls:                           h.TcpOrphanControls,
				TcpAcceptRejectedControls:                   h.TcpAcceptRejectedControls,
				TcpReplacementDroppedBytes:                  h.TcpReplacementDroppedBytes,
				PacketQueues:                                types.ClonePacketQueueTelemetry(h.PacketQueues),
				Fragments:                                   h.Fragments,
				Detector:                                    h.Detector,
				CaptureLosses:                               h.CaptureLosses,
				AnalysisLosses:                              h.AnalysisLosses,
				QueueLosses:                                 h.QueueLosses,
				UnsupportedKindLosses:                       h.UnsupportedKindLosses,
				TransportLosses:                             h.TransportLosses,

				ForwardingRepresentationRefusedPacketProducts:   types.CloneOptionalUint64(h.ForwardingRepresentationRefusedPacketProducts),
				BestEffortNoStreamPacketProducts:                types.CloneOptionalUint64(h.BestEffortNoStreamPacketProducts),
				BestEffortEncodingErrorPacketProducts:           types.CloneOptionalUint64(h.BestEffortEncodingErrorPacketProducts),
				BestEffortDiskWriteFailedPacketProducts:         types.CloneOptionalUint64(h.BestEffortDiskWriteFailedPacketProducts),
				BestEffortDiskCapacityRefusedPacketProducts:     types.CloneOptionalUint64(h.BestEffortDiskCapacityRefusedPacketProducts),
				DnsAnalysisLostOriginalRecords:                  types.CloneOptionalUint64(h.DnsAnalysisLostOriginalRecords),
				PacketAnalysisLostOriginalRecords:               types.CloneOptionalUint64(h.PacketAnalysisLostOriginalRecords),
				BestEffortDiskReplayDiscardedPacketProducts:     types.CloneOptionalUint64(h.BestEffortDiskReplayDiscardedPacketProducts),
				ForwardingPayloadRefusedPacketProducts:          types.CloneOptionalUint64(h.ForwardingPayloadRefusedPacketProducts),
				ForwardingMetadataRefusedPacketProducts:         types.CloneOptionalUint64(h.ForwardingMetadataRefusedPacketProducts),
				BestEffortDiskReplayDiscardedUnknownRecords:     types.CloneOptionalUint64(h.BestEffortDiskReplayDiscardedUnknownRecords),
				BestEffortDiskShutdownDiscardedUnknownRecords:   types.CloneOptionalUint64(h.BestEffortDiskShutdownDiscardedUnknownRecords),
				BestEffortDiskRetirementDiscardedUnknownRecords: types.CloneOptionalUint64(h.BestEffortDiskRetirementDiscardedUnknownRecords),

				ForwardingMetadataEncodingErrorPacketProducts:   types.CloneOptionalUint64(h.ForwardingMetadataEncodingErrorPacketProducts),
				NativeOriginalConversionFailedAttempts:          types.CloneOptionalUint64(h.NativeOriginalConversionFailedAttempts),
				NativeSipMetadataRetentionRefusedPacketProducts: types.CloneOptionalUint64(h.NativeSIPMetadataRetentionRefusedPacketProducts),
				ApplicationFilterRejectedPacketProducts:         types.CloneOptionalUint64(h.ApplicationFilterRejectedPacketProducts),
				CaptureQueueDestinationRefusedPacketProducts:    types.CloneOptionalUint64(h.CaptureQueueDestinationRefusedPacketProducts),
				CaptureQueueShutdownRefusedPacketProducts:       types.CloneOptionalUint64(h.CaptureQueueShutdownRefusedPacketProducts),
			},
			Interfaces:   h.Interfaces,
			Capabilities: h.Capabilities, // Hunter capabilities (filter types, etc.)
		})
	}

	// Inject virtual hunter for TAP nodes (local capture)
	// Only include if no specific hunter ID filter, or filter matches virtual hunter
	if virtualHunter := p.SynthesizeVirtualHunter(); virtualHunter != nil {
		if req.HunterId == "" || req.HunterId == virtualHunter.HunterId {
			// Prepend virtual hunter so it appears first
			connectedHunters = append([]*management.ConnectedHunter{virtualHunter}, connectedHunters...)
		}
	}

	// Query downstream processors for their hunters (aggregates the full hierarchy)
	if p.downstreamManager != nil {
		downstreams := p.downstreamManager.GetAll()
		for _, downstream := range downstreams {
			client := downstream.GetClient()
			if client == nil {
				continue
			}

			// Use short timeout to avoid blocking on slow/unavailable downstream
			queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			resp, err := client.GetHunterStatus(queryCtx, &management.StatusRequest{
				HunterId: req.HunterId, // Pass through any filter
			})
			cancel()

			if err != nil {
				logger.Debug("Failed to query downstream processor for hunter status",
					"downstream_id", downstream.ProcessorID,
					"error", err)
				continue
			}

			// Append downstream hunters to our response
			connectedHunters = append(connectedHunters, resp.Hunters...)
		}
	}

	processorStats := p.statsCollector.GetProto()
	p.populateAdmissionStats(processorStats)
	p.populateStorageStats(processorStats)
	p.populateLIEncodingStats(processorStats)
	p.populateLICallCorrelationStats(processorStats)
	p.populateLIDeliveryStats(processorStats)
	processorStats.SipRetry = p.sipRetryTelemetryProto()
	processorStats.PcapWriter = p.pcapWriterTelemetryProto()

	return &management.StatusResponse{
		Hunters:        connectedHunters,
		ProcessorStats: processorStats,
	}, nil
}

// ListAvailableHunters returns list of all hunters connected to this processor (for TUI hunter selection)
func (p *Processor) ListAvailableHunters(ctx context.Context, req *management.ListHuntersRequest) (*management.ListHuntersResponse, error) {
	hunters := p.hunterManager.GetAll("")

	availableHunters := make([]*management.AvailableHunter, 0, len(hunters))
	for _, h := range hunters {
		// Calculate connection duration (safe: duration won't overflow, max ~292 years)
		durationNs := time.Now().UnixNano() - h.ConnectedAt
		durationSec := uint64(durationNs / 1e9) // #nosec G115

		availableHunters = append(availableHunters, &management.AvailableHunter{
			HunterId:             h.ID,
			Hostname:             h.Hostname,
			Interfaces:           h.Interfaces,
			Status:               h.Status,
			RemoteAddr:           h.RemoteAddr,
			ConnectedDurationSec: durationSec,
			Capabilities:         h.Capabilities, // Hunter capabilities (filter types, etc.)
		})
	}

	// Inject virtual hunter for TAP nodes (local capture)
	if virtualHunter := p.SynthesizeVirtualHunter(); virtualHunter != nil {
		// Prepend virtual hunter so it appears first
		availableHunters = append([]*management.AvailableHunter{{
			HunterId:             virtualHunter.HunterId,
			Hostname:             virtualHunter.Hostname,
			Interfaces:           virtualHunter.Interfaces,
			Status:               virtualHunter.Status,
			RemoteAddr:           "", // Local capture has no remote address
			ConnectedDurationSec: virtualHunter.ConnectedDurationSec,
			Capabilities:         virtualHunter.Capabilities,
		}}, availableHunters...)
	}

	logger.Debug("ListAvailableHunters request", "hunter_count", len(availableHunters))

	return &management.ListHuntersResponse{
		Hunters: availableHunters,
	}, nil
}

// RegisterProcessor registers a downstream processor that forwards packets to this processor
func (p *Processor) RegisterProcessor(ctx context.Context, req *management.ProcessorRegistration) (*management.ProcessorRegistrationResponse, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "processor registration is required")
	}
	bits, err := packetwire.NegotiateLinkTypeBits(req.RawLinkTypeBits, packetwire.FullLinkTypeBits)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	profile, err := packetwire.NegotiatePacketViewProfile(req.PacketViewProfile, packetwire.OriginalPacketViewProfile)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	offline, err := packetwire.NegotiateOfflineProvenanceVersion(req.OfflineProvenanceVersion, packetwire.OfflineProvenanceVersion)
	if err != nil || offline != 0 && profile != packetwire.OriginalPacketViewProfile {
		return nil, status.Error(codes.InvalidArgument, "offline provenance requires original packet view")
	}
	if err := packetwire.ValidateReliableFragmentVersions(req.FragmentOriginalsVersion, req.FragmentViewRecipeVersion); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if req.FragmentOriginalsVersion != 0 && (offline != packetwire.OfflineProvenanceVersion || req.PacketStreamRegistrationVersion != streamregistration.Version) {
		return nil, status.Error(codes.InvalidArgument, "physical fragment relay requires exact file provenance and versioned packet registration")
	}
	for _, liveOffer := range [...]uint32{req.LiveFragmentOriginalsVersion, req.BestEffortLiveFragmentOriginalsVersion} {
		if liveOffer != 0 && (liveOffer != packetwire.LiveFragmentOriginalsVersion ||
			profile != packetwire.OriginalPacketViewProfile || req.PacketStreamRegistrationVersion != streamregistration.Version) {
			return nil, status.Error(codes.InvalidArgument, "live physical fragment relay requires a supported version, original packet view, and versioned packet registration")
		}
	}
	if req.BestEffortLiveTcpOriginalsVersion != 0 && (req.BestEffortLiveTcpOriginalsVersion != packetwire.LiveTCPOriginalsVersion ||
		profile != packetwire.OriginalPacketViewProfile || req.PacketStreamRegistrationVersion != streamregistration.Version) {
		return nil, status.Error(codes.InvalidArgument, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if req.ReliableLiveTcpOriginalsVersion != 0 && (req.ReliableLiveTcpOriginalsVersion != packetwire.LiveTCPOriginalsVersion ||
		profile != packetwire.OriginalPacketViewProfile || req.PacketStreamRegistrationVersion != streamregistration.Version) {
		return nil, status.Error(codes.InvalidArgument, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if req.BestEffortReplayRelayVersion != 0 && (req.BestEffortReplayRelayVersion != packetwire.BestEffortReplayRelayVersion ||
		offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile || req.PacketStreamRegistrationVersion != streamregistration.Version) {
		return nil, status.Error(codes.InvalidArgument, "best-effort replay relay requires exact file provenance and versioned packet registration")
	}
	if req.OfflineTcpOriginalsVersion != 0 && (req.OfflineTcpOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
		req.BestEffortReplayRelayVersion != packetwire.BestEffortReplayRelayVersion) {
		return nil, status.Error(codes.InvalidArgument, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if req.ReliableOfflineTcpOriginalsVersion != 0 && (req.ReliableOfflineTcpOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
		offline != packetwire.OfflineProvenanceVersion || profile != packetwire.OriginalPacketViewProfile || req.PacketStreamRegistrationVersion != streamregistration.Version) {
		return nil, status.Error(codes.InvalidArgument, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}

	mode, apiMajor, kinds, profileRevision, notice, negotiationErr := p.negotiateEventForwarding(req.EventForwarding)
	if negotiationErr != nil {
		return nil, status.Error(codes.FailedPrecondition, negotiationErr.Error())
	}
	logger.Info("Downstream processor registration",
		"processor_id", req.ProcessorId,
		"listen_address", req.ListenAddress,
		"version", req.Version)

	// Calculate hierarchy depth from upstream chain
	// Depth = len(upstream_chain) + 1 (since this processor adds one more level)
	// Example: upstream_chain = ["root"] means registering processor is at depth 1
	// Example: upstream_chain = ["root", "intermediate"] means registering processor is at depth 2
	hierarchyDepth := len(req.UpstreamChain) + 1

	// Check if hierarchy depth exceeds maximum
	if hierarchyDepth > constants.MaxHierarchyDepth {
		errMsg := fmt.Sprintf("hierarchy depth %d exceeds maximum allowed depth %d", hierarchyDepth, constants.MaxHierarchyDepth)
		logger.Warn("Rejecting processor registration: depth limit exceeded",
			"processor_id", req.ProcessorId,
			"hierarchy_depth", hierarchyDepth,
			"max_depth", constants.MaxHierarchyDepth)
		return &management.ProcessorRegistrationResponse{
			Accepted: false,
			Error:    errMsg,
		}, nil
	}

	// Check for cycles in the upstream chain
	// A cycle occurs if this processor's ID appears in the registering processor's upstream chain
	// Example: A → B → C → A (cycle) - when A tries to register with C,
	// C's ID would already be in A's upstream chain
	for _, upstreamID := range req.UpstreamChain {
		if upstreamID == p.config.ProcessorID {
			errMsg := fmt.Sprintf("cycle detected: processor %s is already in the upstream chain %v",
				p.config.ProcessorID, req.UpstreamChain)
			logger.Warn("Rejecting processor registration: cycle detected",
				"processor_id", req.ProcessorId,
				"this_processor_id", p.config.ProcessorID,
				"upstream_chain", req.UpstreamChain)
			return &management.ProcessorRegistrationResponse{
				Accepted: false,
				Error:    errMsg,
			}, nil
		}
	}

	lossVersion, lossGeneration, lossErr := p.negotiateLossReports(ctx, req.ProcessorId, req.EventForwarding, mode)
	if lossErr != nil {
		return nil, lossErr
	}
	packetVersion, packetGeneration, err := streamregistration.Packet.Negotiate(req.GetPacketStreamRegistrationVersion(), mode == management.ForwardingMode_FORWARDING_MODE_PACKETS)
	if err != nil {
		return nil, err
	}
	peer := lossPeerFingerprint(ctx)
	physicalRelayTrusted := (req.FragmentOriginalsVersion != 0 || req.LiveFragmentOriginalsVersion != 0 || req.BestEffortLiveFragmentOriginalsVersion != 0 ||
		req.BestEffortReplayRelayVersion != 0 || req.ReliableOfflineTcpOriginalsVersion != 0 || req.BestEffortLiveTcpOriginalsVersion != 0 || req.ReliableLiveTcpOriginalsVersion != 0) &&
		packetVersion == streamregistration.Version && len(peer) != 0 && radiusStreamSourceTrusted(ctx, req.ProcessorId)
	// These v2 selections are pinned for the downstream registration. Let a
	// concurrent cold start resolve its initial upstream route before sampling
	// them, or a healthy chain can stay on v1 until a relay reconnects.
	needsRoute := req.ReliableOfflineTcpOriginalsV2 && req.ReliableOfflineTcpOriginalsVersion != 0 ||
		req.BestEffortLiveTcpOriginalsV2 && req.BestEffortLiveTcpOriginalsVersion != 0 ||
		req.ReliableLiveTcpOriginalsV2 && req.ReliableLiveTcpOriginalsVersion != 0
	if physicalRelayTrusted && needsRoute && p.supportsLiveFragmentPacketRelay() {
		if err := p.upstreamManager.WaitInitialPacketRoute(ctx); err != nil {
			return nil, status.FromContextError(err).Err()
		}
	}
	var fragments, recipe, liveFragments, bestEffortLiveFragments, bestEffortReplayRelay, offlineTCPOriginals, reliableOfflineTCPOriginals, bestEffortLiveTCP, reliableLiveTCP uint32
	if req.FragmentOriginalsVersion != 0 && physicalRelayTrusted && p.supportsReliableFragmentCustody() {
		fragments, recipe = req.FragmentOriginalsVersion, req.FragmentViewRecipeVersion
	}
	if req.LiveFragmentOriginalsVersion != 0 && physicalRelayTrusted && p.supportsReliableLiveFragmentRoute() {
		liveFragments = req.LiveFragmentOriginalsVersion
	}
	if req.BestEffortLiveFragmentOriginalsVersion != 0 && physicalRelayTrusted && p.supportsBestEffortLiveFragmentRoute() {
		bestEffortLiveFragments = req.BestEffortLiveFragmentOriginalsVersion
	}
	if req.BestEffortLiveTcpOriginalsVersion != 0 && physicalRelayTrusted && p.supportsBestEffortLiveTCPRoute() {
		bestEffortLiveTCP = req.BestEffortLiveTcpOriginalsVersion
	}
	bestEffortLiveTCPV2 := req.BestEffortLiveTcpOriginalsV2 && bestEffortLiveTCP == packetwire.LiveTCPOriginalsVersion &&
		p.supportsBestEffortLiveTCPVersion(packetwire.LiveTCPFragmentOriginalsVersion)
	if req.ReliableLiveTcpOriginalsVersion != 0 && physicalRelayTrusted && p.supportsReliableLiveTCPRoute() {
		reliableLiveTCP = req.ReliableLiveTcpOriginalsVersion
	}
	reliableLiveTCPV2 := req.ReliableLiveTcpOriginalsV2 && reliableLiveTCP == packetwire.LiveTCPOriginalsVersion &&
		p.supportsReliableLiveTCPVersion(packetwire.LiveTCPFragmentOriginalsVersion)
	if req.BestEffortReplayRelayVersion != 0 && physicalRelayTrusted && p.supportsBestEffortReplayRelay() {
		bestEffortReplayRelay = req.BestEffortReplayRelayVersion
	}
	// A relay can register its local capability while its upstream connects.
	// Replay admission requires a compatible upstream before confirming readiness.
	if req.OfflineTcpOriginalsVersion != 0 && bestEffortReplayRelay != 0 &&
		(p.supportsOfflineTCPOriginals() || p.supportsLiveFragmentPacketRelay()) {
		offlineTCPOriginals = req.OfflineTcpOriginalsVersion
	}
	bestEffortOfflineTCPOriginalsV2 := req.BestEffortOfflineTcpOriginalsV2 && offlineTCPOriginals == packetwire.OfflineTCPOriginalsVersion
	if req.ReliableOfflineTcpOriginalsVersion != 0 && physicalRelayTrusted &&
		(p.supportsReliableOfflineTCPOriginals() || p.supportsReliableOfflineTCPPacketRelay()) {
		reliableOfflineTCPOriginals = req.ReliableOfflineTcpOriginalsVersion
	}
	reliableOfflineTCPV2 := req.ReliableOfflineTcpOriginalsV2 && reliableOfflineTCPOriginals == packetwire.OfflineTCPOriginalsVersion &&
		p.supportsReliableOfflineTCPVersion(packetwire.OfflineTCPFragmentOriginalsVersion)
	streamVersion, streamGeneration, err := eventregistration.Negotiate(req.EventForwarding.GetEventStreamRegistrationVersion(), mode == management.ForwardingMode_FORWARDING_MODE_EVENTS)
	if err != nil {
		return nil, err
	}
	err = p.downstreamManager.Register(req.ProcessorId, req.ListenAddress, req.Version, downstream.ForwardingContract{
		LossReportVersion: lossVersion, LossReportGeneration: lossGeneration, LossReportPeerFingerprint: peer,
		PacketStreamGeneration: packetGeneration,
		EventStreamGeneration:  streamGeneration,
		Mode:                   mode, EventAPIMajor: apiMajor, EventKinds: kinds, SemanticProfileRevision: profileRevision, RawLinkTypeBits: bits, PacketViewProfile: profile, OfflineProvenanceVersion: offline,
		FragmentOriginalsVersion: fragments, FragmentViewRecipeVersion: recipe,
		LiveFragmentOriginalsVersion:           liveFragments,
		BestEffortLiveFragmentOriginalsVersion: bestEffortLiveFragments,
		BestEffortReplayRelayVersion:           bestEffortReplayRelay,
		OfflineTCPOriginalsVersion:             offlineTCPOriginals,
		BestEffortOfflineTCPOriginalsV2:        bestEffortOfflineTCPOriginalsV2,
		ReliableOfflineTCPOriginalsVersion:     reliableOfflineTCPOriginals,
		ReliableOfflineTCPOriginalsV2:          reliableOfflineTCPV2,
		BestEffortLiveTCPOriginalsVersion:      bestEffortLiveTCP,
		BestEffortLiveTCPOriginalsV2:           bestEffortLiveTCPV2,
		ReliableLiveTCPOriginalsVersion:        reliableLiveTCP,
		ReliableLiveTCPOriginalsV2:             reliableLiveTCPV2,
	})
	if err != nil {
		return &management.ProcessorRegistrationResponse{
			Accepted: false,
			Error:    err.Error(),
		}, nil
	}

	// Add processor to proxy manager's topology cache for routing
	processorNode := &proxy.ProcessorNode{
		ID:             req.ProcessorId,
		Address:        req.ListenAddress,
		ParentID:       p.config.ProcessorID, // This processor is the parent
		HierarchyDepth: int32(hierarchyDepth),
		Reachable:      true,
		Metadata: map[string]string{
			"version": req.Version,
		},
	}
	p.proxyManager.AddProcessor(processorNode)

	logger.Debug("Publishing PROCESSOR_CONNECTED topology event",
		"processor_id", req.ProcessorId,
		"listen_address", req.ListenAddress)

	// Query the downstream's topology to get its hunters (including virtual hunter for TAPs)
	// This is done after registration so we have a client connection to the downstream
	var hunters []*management.ConnectedHunter
	var childBatchReports *management.PacketBatchReportSet
	var childWorkCounters *management.PacketWorkCounters
	var childRawPacketReceiver *management.RawPacketReceiverCounters
	var childForwardingCounters *management.ForwardingCounters
	var childSipRetry *management.SIPRetryTelemetry
	var childPcapWriter *management.PcapWriterTelemetry
	if downstream := p.downstreamManager.Get(req.ProcessorId); downstream != nil {
		if client := downstream.GetClient(); client != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			resp, err := client.GetTopology(ctx, &management.TopologyRequest{})
			cancel()
			if err == nil && resp.Processor != nil {
				hunters = make([]*management.ConnectedHunter, len(resp.Processor.Hunters))
				for i, hunter := range resp.Processor.Hunters {
					if hunter != nil {
						hunters[i] = proto.Clone(hunter).(*management.ConnectedHunter)
					}
				}
				childBatchReports = batchreport.CloneSet(resp.Processor.PacketBatchReports)
				childWorkCounters = processorcount.CloneWork(resp.Processor.PacketWorkCounters)
				childRawPacketReceiver = types.CloneRawPacketReceiverCounters(resp.Processor.RawPacketReceiver)
				childForwardingCounters = processorcount.CloneForwarding(resp.Processor.ForwardingCounters)
				if resp.Processor.SipRetry != nil {
					childSipRetry = proto.Clone(resp.Processor.SipRetry).(*management.SIPRetryTelemetry)
				}
				if resp.Processor.PcapWriter != nil {
					childPcapWriter = proto.Clone(resp.Processor.PcapWriter).(*management.PcapWriterTelemetry)
				}
				logger.Debug("Retrieved hunters from downstream processor",
					"processor_id", req.ProcessorId,
					"hunter_count", len(hunters))
			} else if err != nil {
				logger.Debug("Could not query downstream topology for hunters",
					"processor_id", req.ProcessorId,
					"error", err)
			}
		}
	}

	// Publish topology update event so upstream processors learn about this new processor
	topologyUpdate := &management.TopologyUpdate{
		UpdateType:  management.TopologyUpdateType_TOPOLOGY_PROCESSOR_CONNECTED,
		ProcessorId: p.config.ProcessorID, // The processor where this event occurred
		TimestampNs: time.Now().UnixNano(),
		Event: &management.TopologyUpdate_ProcessorConnected{
			ProcessorConnected: &management.ProcessorConnectedEvent{
				Processor: &management.ProcessorNode{
					ProcessorId:        req.ProcessorId,
					Address:            req.ListenAddress,
					Status:             management.ProcessorStatus_PROCESSOR_HEALTHY,
					UpstreamProcessor:  p.config.ProcessorID,
					HierarchyDepth:     uint32(hierarchyDepth),
					Reachable:          true,
					Hunters:            hunters,
					PacketBatchReports: childBatchReports,
					PacketWorkCounters: childWorkCounters,
					RawPacketReceiver:  childRawPacketReceiver,
					ForwardingCounters: childForwardingCounters,
					SipRetry:           childSipRetry,
					PcapWriter:         childPcapWriter,
				},
			},
		},
	}
	p.proxyManager.PublishTopologyUpdate(topologyUpdate)

	return &management.ProcessorRegistrationResponse{
		Accepted:                        true,
		UpstreamProcessorId:             p.config.ProcessorID,
		PacketStreamRegistrationVersion: packetVersion,
		PacketStreamGeneration:          packetGeneration,
		EventStreamRegistrationVersion:  streamVersion, EventStreamGeneration: streamGeneration,
		LossReportVersion: lossVersion, LossReportGeneration: lossGeneration,
		RawRelayVersion:   1,
		RawLinkTypeBits:   packetwire.WireLinkTypeSelection(req.RawLinkTypeBits, bits),
		PacketViewProfile: profile, OfflineProvenanceVersion: offline,
		FragmentOriginalsVersion: fragments, FragmentViewRecipeVersion: recipe,
		LiveFragmentOriginalsVersion:           liveFragments,
		BestEffortLiveFragmentOriginalsVersion: bestEffortLiveFragments,
		BestEffortReplayRelayVersion:           bestEffortReplayRelay,
		OfflineTcpOriginalsVersion:             offlineTCPOriginals,
		BestEffortOfflineTcpOriginalsV2:        bestEffortOfflineTCPOriginalsV2,
		ReliableOfflineTcpOriginalsVersion:     reliableOfflineTCPOriginals,
		ReliableOfflineTcpOriginalsV2:          reliableOfflineTCPV2,
		BestEffortLiveTcpOriginalsVersion:      bestEffortLiveTCP,
		BestEffortLiveTcpOriginalsV2:           bestEffortLiveTCPV2,
		ReliableLiveTcpOriginalsVersion:        reliableLiveTCP,
		ReliableLiveTcpOriginalsV2:             reliableLiveTCPV2,
		AcceptedForwardingMode:                 mode, AcceptedEventApiMajor: apiMajor, AcceptedEventKinds: kinds, AcceptedSemanticProfileRevision: profileRevision, ForwardingNotice: notice,
	}, nil
}

// GetTopology returns the complete downstream topology (processors and hunters)
func (p *Processor) GetTopology(ctx context.Context, req *management.TopologyRequest) (*management.TopologyResponse, error) {
	logger.Debug("GetTopology request")

	// Get hunters for this processor
	hunters := p.hunterManager.GetAll("")
	connectedHunters := make([]*management.ConnectedHunter, 0, len(hunters))
	for _, h := range hunters {
		durationNs := time.Now().UnixNano() - h.ConnectedAt
		durationSec := uint64(durationNs / 1e9) // #nosec G115

		connectedHunters = append(connectedHunters, &management.ConnectedHunter{
			PacketReceiptCounters: processorcount.CloneReceipt(h.PacketReceiptCounters),
			HunterId:              h.ID,
			SourceStatsReported:   proto.Bool(h.StatsReported),
			Hostname:              h.Hostname,
			RemoteAddr:            h.RemoteAddr,
			Status:                h.Status,
			ConnectedDurationSec:  durationSec,
			LastHeartbeatNs:       h.LastHeartbeat,
			Stats: &management.HunterStats{
				MediaRules:                                  p.remoteMediaRuleStatus(h.ID),
				LearnedRules:                                p.remoteLearnedRuleStatus(h.ID),
				RtpEbpf:                                     p.hunterManager.AdmissionStatus(h.ID),
				PacketsCaptured:                             h.PacketsCaptured,
				PacketsMatched:                              h.PacketsMatched,
				PacketsForwarded:                            h.PacketsForwarded,
				PacketsDropped:                              h.PacketsDropped,
				CounterEpoch:                                h.CounterEpoch,
				CountersSaturated:                           types.CloneOptionalBool(h.CountersSaturated),
				CaptureBufferRegularDrops:                   h.CaptureBufferRegularDrops,
				CaptureBufferSipDrops:                       h.CaptureBufferSIPDrops,
				CaptureBufferSipDemotions:                   h.CaptureBufferSIPDemotions,
				BatchChannelDrops:                           h.BatchChannelDrops,
				ProcessorSelection:                          h.ProcessorSelection,
				RawPackets:                                  h.RawPackets,
				EventLossStatus:                             h.EventLossStatus,
				BatchQueueRefusedPacketProducts:             h.BatchQueueRefusedPacketProducts,
				SendErrorPacketProducts:                     types.CloneOptionalUint64(h.SendErrorPacketProducts),
				ObservedCaptureBoundaryRefusedAttempts:      types.CloneOptionalUint64(h.ObservedCaptureBoundaryRefusedAttempts),
				PrequeueBoundaryRefusedPacketProducts:       types.CloneOptionalUint64(h.PrequeueBoundaryRefusedPacketProducts),
				QueuedBoundaryRefusedPacketProducts:         types.CloneOptionalUint64(h.QueuedBoundaryRefusedPacketProducts),
				NativeAnalysisLostOriginalRecords:           types.CloneOptionalUint64(h.NativeAnalysisLostOriginalRecords),
				BestEffortHandedOffPacketProducts:           types.CloneOptionalUint64(h.BestEffortHandedOffPacketProducts),
				RawDestinationRefusedPacketProducts:         types.CloneOptionalUint64(h.RawDestinationRefusedPacketProducts),
				SelectedPacketProducts:                      types.CloneOptionalUint64(h.SelectedPacketProducts),
				ShutdownDiscardedPacketProducts:             types.CloneOptionalUint64(h.ShutdownDiscardedPacketProducts),
				ManagerRetirementDiscardedPacketProducts:    types.CloneOptionalUint64(h.ManagerRetirementDiscardedPacketProducts),
				SelectionRevalidationRejectedPacketProducts: types.CloneOptionalUint64(h.SelectionRevalidationRejectedPacketProducts),
				CaptureQueueRetiredPacketProducts:           h.CaptureQueueRetiredPacketProducts,
				RetirementDiscards:                          h.RetirementDiscards,
				CaptureBufferRegularLen:                     h.CaptureBufferRegularLen,
				CaptureBufferRegularCapacity:                h.CaptureBufferRegularCapacity,
				CaptureBufferSipLen:                         h.CaptureBufferSIPLen,
				CaptureBufferSipCapacity:                    h.CaptureBufferSIPCapacity,
				CaptureBufferOutputLen:                      h.CaptureBufferOutputLen,
				CaptureBufferOutputCapacity:                 h.CaptureBufferOutputCapacity,
				BufferBytes:                                 h.BufferBytes,
				ActiveFilters:                               h.ActiveFilters,
				CpuPercent:                                  h.CpuPercent,
				CpuCapacityCores:                            h.CPUCapacityCores,
				MetricsSampleTimeNs:                         h.MetricsSampleTimeNS,
				MemoryRssBytes:                              h.MemoryRssBytes,
				MemoryLimitBytes:                            h.MemoryLimitBytes,
				MemoryRssAvailable:                          h.MemoryRSSAvailable,
				MemoryLimitState:                            h.MemoryLimitState,
				RtpOwnershipUnresolved:                      h.RTPOwnershipUnresolved,
				RtpOwnershipAmbiguous:                       h.RTPOwnershipAmbiguous,
				IdentityInheritanceSuppressed:               h.IdentityInheritanceSuppressed,
				TcpCounters:                                 processorcount.CloneMetadata(h.TcpCounters),
				TcpEstablishedIdleRetentions:                h.TcpEstablishedIdleRetentions,
				TcpPreRearmDiscardedChunks:                  h.TcpPreRearmDiscardedChunks,
				TcpRearmRejectedChunks:                      h.TcpRearmRejectedChunks,
				TcpRearmKeepaliveChunks:                     h.TcpRearmKeepaliveChunks,
				TcpOrphanControls:                           h.TcpOrphanControls,
				TcpAcceptRejectedControls:                   h.TcpAcceptRejectedControls,
				TcpReplacementDroppedBytes:                  h.TcpReplacementDroppedBytes,
				PacketQueues:                                types.ClonePacketQueueTelemetry(h.PacketQueues),
				Fragments:                                   h.Fragments,
				Detector:                                    h.Detector,
				CaptureLosses:                               h.CaptureLosses,
				AnalysisLosses:                              h.AnalysisLosses,
				QueueLosses:                                 h.QueueLosses,
				UnsupportedKindLosses:                       h.UnsupportedKindLosses,
				TransportLosses:                             h.TransportLosses,

				ForwardingRepresentationRefusedPacketProducts:   types.CloneOptionalUint64(h.ForwardingRepresentationRefusedPacketProducts),
				BestEffortNoStreamPacketProducts:                types.CloneOptionalUint64(h.BestEffortNoStreamPacketProducts),
				BestEffortEncodingErrorPacketProducts:           types.CloneOptionalUint64(h.BestEffortEncodingErrorPacketProducts),
				BestEffortDiskWriteFailedPacketProducts:         types.CloneOptionalUint64(h.BestEffortDiskWriteFailedPacketProducts),
				BestEffortDiskCapacityRefusedPacketProducts:     types.CloneOptionalUint64(h.BestEffortDiskCapacityRefusedPacketProducts),
				DnsAnalysisLostOriginalRecords:                  types.CloneOptionalUint64(h.DnsAnalysisLostOriginalRecords),
				PacketAnalysisLostOriginalRecords:               types.CloneOptionalUint64(h.PacketAnalysisLostOriginalRecords),
				BestEffortDiskReplayDiscardedPacketProducts:     types.CloneOptionalUint64(h.BestEffortDiskReplayDiscardedPacketProducts),
				ForwardingPayloadRefusedPacketProducts:          types.CloneOptionalUint64(h.ForwardingPayloadRefusedPacketProducts),
				ForwardingMetadataRefusedPacketProducts:         types.CloneOptionalUint64(h.ForwardingMetadataRefusedPacketProducts),
				BestEffortDiskReplayDiscardedUnknownRecords:     types.CloneOptionalUint64(h.BestEffortDiskReplayDiscardedUnknownRecords),
				BestEffortDiskShutdownDiscardedUnknownRecords:   types.CloneOptionalUint64(h.BestEffortDiskShutdownDiscardedUnknownRecords),
				BestEffortDiskRetirementDiscardedUnknownRecords: types.CloneOptionalUint64(h.BestEffortDiskRetirementDiscardedUnknownRecords),

				ForwardingMetadataEncodingErrorPacketProducts:   types.CloneOptionalUint64(h.ForwardingMetadataEncodingErrorPacketProducts),
				NativeOriginalConversionFailedAttempts:          types.CloneOptionalUint64(h.NativeOriginalConversionFailedAttempts),
				NativeSipMetadataRetentionRefusedPacketProducts: types.CloneOptionalUint64(h.NativeSIPMetadataRetentionRefusedPacketProducts),
				ApplicationFilterRejectedPacketProducts:         types.CloneOptionalUint64(h.ApplicationFilterRejectedPacketProducts),
				CaptureQueueDestinationRefusedPacketProducts:    types.CloneOptionalUint64(h.CaptureQueueDestinationRefusedPacketProducts),
				CaptureQueueShutdownRefusedPacketProducts:       types.CloneOptionalUint64(h.CaptureQueueShutdownRefusedPacketProducts),
			},
			Interfaces:   h.Interfaces,
			Capabilities: h.Capabilities,
		})
	}

	// Inject virtual hunter for TAP nodes (local capture)
	if virtualHunter := p.SynthesizeVirtualHunter(); virtualHunter != nil {
		// Prepend virtual hunter so it appears first
		connectedHunters = append([]*management.ConnectedHunter{virtualHunter}, connectedHunters...)
	}

	// Get processor stats
	processorStats := p.statsCollector.GetProto()
	p.populateAdmissionStats(processorStats)

	// Get upstream processor ID (empty if this is the root processor)
	upstreamProcessorID := ""
	if p.upstreamManager != nil {
		upstreamProcessorID = p.upstreamManager.GetUpstreamProcessorID()
	}

	// Determine node type and capture interfaces
	nodeType := management.NodeType_NODE_TYPE_PROCESSOR
	var captureInterfaces []string
	if p.IsLocalMode() {
		nodeType = management.NodeType_NODE_TYPE_TAP
		captureInterfaces = p.GetCaptureInterfaces()
	}

	// Recursively query downstream processors
	node, err := p.downstreamManager.GetTopology(
		ctx,
		p.config.ProcessorID,
		processorStats.Status,
		upstreamProcessorID,
		connectedHunters,
		nodeType,
		captureInterfaces,
	)
	if err != nil {
		return nil, err
	}

	node.PacketBatchReports = p.packetBatchReports()
	node.PacketWorkCounters = p.packetWorkSnapshot()
	node.RawPacketReceiver = types.CloneRawPacketReceiverCounters(processorStats.GetRawPackets().GetReceiver())
	node.ForwardingCounters = p.forwardingSnapshot()
	node.SipRetry = p.sipRetryTelemetryProto()
	node.PcapWriter = p.pcapWriterTelemetryProto()
	return &management.TopologyResponse{
		Processor: node,
	}, nil
}

// SubscribeTopology subscribes to real-time topology updates (Management Service)
// Clients should call GetTopology() first to get the current state, then subscribe for updates
func (p *Processor) SubscribeTopology(req *management.TopologySubscribeRequest, stream management.ManagementService_SubscribeTopologyServer) error {
	// Generate subscriber ID from request
	subscriberID := req.ClientId
	if subscriberID == "" {
		subscriberID = fmt.Sprintf("subscriber-%d", time.Now().UnixNano())
	}

	logger.Info("Topology subscription request",
		"subscriber_id", subscriberID,
		"include_downstream", req.IncludeDownstream)

	// Register subscriber in proxy manager
	updateChan := p.proxyManager.RegisterSubscriber(subscriberID)

	// Cleanup on disconnect
	defer func() {
		p.proxyManager.UnregisterSubscriber(subscriberID)
		logger.Info("Topology subscription ended", "subscriber_id", subscriberID)
	}()

	logger.Info("Topology subscription active, streaming updates", "subscriber_id", subscriberID)

	// Stream topology updates
	for {
		select {
		case <-stream.Context().Done():
			logger.Debug("SubscribeTopology: stream context cancelled",
				"subscriber_id", subscriberID,
				"error", stream.Context().Err())
			return nil
		case update, ok := <-updateChan:
			if !ok {
				logger.Debug("SubscribeTopology: update channel closed",
					"subscriber_id", subscriberID)
				return nil
			}

			logger.Debug("Sending topology update",
				"subscriber_id", subscriberID,
				"update_type", update.UpdateType)

			if err := stream.Send(update); err != nil {
				logger.Error("Failed to send topology update",
					"subscriber_id", subscriberID,
					"error", err)
				return err
			}

			logger.Debug("Topology update sent successfully",
				"subscriber_id", subscriberID,
				"update_type", update.UpdateType)
		}
	}
}

// UpdateFilter adds or modifies a durably committed managed filter.
func (p *Processor) UpdateFilter(ctx context.Context, filter *management.Filter) (*management.FilterUpdateResult, error) {
	if filter != nil {
		if err := p.rejectLIOwnedFilterMutation(filter.Id); err != nil {
			return nil, status.Error(codes.PermissionDenied, err.Error())
		}
	}
	count, err := p.updateManagedFilter(filter)
	if err != nil {
		return nil, filterMutationStatus(err)
	}
	return &management.FilterUpdateResult{Success: true, HuntersUpdated: count}, nil
}

// DeleteFilter durably removes managed desired policy before applying it.
func (p *Processor) DeleteFilter(ctx context.Context, req *management.FilterDeleteRequest) (*management.FilterUpdateResult, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "filter delete request is required")
	}
	if err := p.rejectLIOwnedFilterMutation(req.FilterId); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	count, err := p.deleteManagedFilter(req.FilterId)
	if err != nil {
		return nil, filterMutationStatus(err)
	}
	return &management.FilterUpdateResult{Success: true, HuntersUpdated: count}, nil
}

// UpdateFilterOnProcessor adds or modifies a filter on a specific processor (Management Service)
// Implements processor-scoped filter operations for multi-level management
func (p *Processor) UpdateFilterOnProcessor(ctx context.Context, req *management.ProcessorFilterRequest) (*management.FilterUpdateResult, error) {
	if req == nil || req.Filter == nil {
		return nil, status.Error(codes.InvalidArgument, "filter request is required")
	}
	// Extract audit context for logging
	audit := extractAuditContext(ctx, "UpdateFilter")

	// Log operation start with filter details
	logAuditOperationStart(audit, req.ProcessorId, "filter_type", req.Filter.Type)

	// Verify authorization token if present (must happen before routing)
	if req.AuthToken != nil {
		// Convert protobuf token to internal type
		token, err := proxy.ConvertProtoToken(req.AuthToken)
		if err != nil {
			logAuditAuthFailure(audit, req.ProcessorId, "token_conversion_failed: "+err.Error(), 0)
			logAuditOperationResult(audit, req.ProcessorId, false, err,
				"reason", "invalid_auth_token")
			return nil, status.Errorf(codes.Unauthenticated, "invalid authorization token: %v", err)
		}

		// Verify token signature and expiration
		if err := p.proxyManager.VerifyAuthToken(token, req.ProcessorId); err != nil {
			logAuditAuthFailure(audit, req.ProcessorId, err.Error(), 0)
			logAuditOperationResult(audit, req.ProcessorId, false, err,
				"reason", "auth_verification_failed",
				"issuer_id", req.AuthToken.IssuerId,
				"expires_at", token.ExpiresAt)
			return nil, status.Errorf(codes.Unauthenticated, "authorization failed: %v", err)
		}

		logAuditAuthSuccess(audit, req.ProcessorId, req.AuthToken.IssuerId, 0)
	}

	// Use proxy manager to determine routing
	routingDecision, err := p.proxyManager.RouteToProcessor(ctx, req.ProcessorId)
	if err != nil {
		// RouteToProcessor returns gRPC status errors
		logAuditOperationResult(audit, req.ProcessorId, false, err, "reason", "routing_failed")
		return nil, err
	}

	// Check if target is local processor
	if routingDecision.IsLocal {
		// Handle locally
		logger.Debug("Target is local processor, handling directly")
		if err := p.rejectLIOwnedFilterMutation(req.Filter.Id); err != nil {
			return nil, err
		}
		huntersUpdated, err := p.updateManagedFilter(req.Filter)
		if err != nil {
			resultErr := filterMutationStatus(err)
			logAuditOperationResult(audit, req.ProcessorId, false, resultErr, "chain_depth", 0)
			return nil, resultErr
		}

		logAuditOperationResult(audit, req.ProcessorId, true, nil,
			"hunters_updated", huntersUpdated,
			"chain_depth", 0)

		return &management.FilterUpdateResult{
			Success:        true,
			HuntersUpdated: huntersUpdated,
		}, nil
	}

	// Target is a downstream processor - need to route the request
	logger.Debug("Target is downstream processor, routing request",
		"target_processor_id", req.ProcessorId,
		"downstream_processor_id", routingDecision.DownstreamProcessorID,
		"chain_depth", routingDecision.Depth,
		"recommended_timeout", routingDecision.RecommendedTimeout)

	// Build processor path for chain error context
	processorPath := []string{p.config.ProcessorID}

	// Apply recommended timeout to context for this operation
	// Timeout scales with chain depth: 5s base + 500ms per hop
	timeoutCtx, cancel := context.WithTimeout(ctx, routingDecision.RecommendedTimeout)
	defer cancel()

	// Forward request using downstream manager (handles chain error wrapping)
	result, err := p.downstreamManager.ForwardUpdateFilter(
		timeoutCtx,
		routingDecision.DownstreamProcessorID,
		req,
		processorPath,
		p.config.ProcessorID,
	)
	if err != nil {
		logAuditOperationResult(audit, req.ProcessorId, false, err,
			"reason", "forward_failed",
			"downstream_processor_id", routingDecision.DownstreamProcessorID,
			"chain_depth", routingDecision.Depth)
		// Convert ChainError to gRPC status if needed
		return nil, p.convertChainErrorToStatus(err)
	}

	logAuditOperationResult(audit, req.ProcessorId, true, nil,
		"hunters_updated", result.HuntersUpdated,
		"chain_depth", routingDecision.Depth)

	return result, nil
}

// DeleteFilterOnProcessor removes a filter from a specific processor (Management Service)
// Implements processor-scoped filter operations for multi-level management
func (p *Processor) DeleteFilterOnProcessor(ctx context.Context, req *management.ProcessorFilterDeleteRequest) (*management.FilterUpdateResult, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "filter delete request is required")
	}
	// Extract audit context for logging
	audit := extractAuditContext(ctx, "DeleteFilter")

	// Log operation start
	logAuditOperationStart(audit, req.ProcessorId)

	// Verify authorization token if present (must happen before routing)
	if req.AuthToken != nil {
		// Convert protobuf token to internal type
		token, err := proxy.ConvertProtoToken(req.AuthToken)
		if err != nil {
			logAuditAuthFailure(audit, req.ProcessorId, "token_conversion_failed: "+err.Error(), 0)
			logAuditOperationResult(audit, req.ProcessorId, false, err,
				"reason", "invalid_auth_token")
			return nil, status.Errorf(codes.Unauthenticated, "invalid authorization token: %v", err)
		}

		// Verify token signature and expiration
		if err := p.proxyManager.VerifyAuthToken(token, req.ProcessorId); err != nil {
			logAuditAuthFailure(audit, req.ProcessorId, err.Error(), 0)
			logAuditOperationResult(audit, req.ProcessorId, false, err,
				"reason", "auth_verification_failed",
				"issuer_id", req.AuthToken.IssuerId,
				"expires_at", token.ExpiresAt)
			return nil, status.Errorf(codes.Unauthenticated, "authorization failed: %v", err)
		}

		logAuditAuthSuccess(audit, req.ProcessorId, req.AuthToken.IssuerId, 0)
	}

	// Use proxy manager to determine routing
	routingDecision, err := p.proxyManager.RouteToProcessor(ctx, req.ProcessorId)
	if err != nil {
		// RouteToProcessor returns gRPC status errors
		logAuditOperationResult(audit, req.ProcessorId, false, err, "reason", "routing_failed")
		return nil, err
	}

	// Check if target is local processor
	if routingDecision.IsLocal {
		// Handle locally
		logger.Debug("Target is local processor, handling directly")

		if err := p.rejectLIOwnedFilterMutation(req.FilterId); err != nil {
			return nil, err
		}
		huntersUpdated, err := p.deleteManagedFilter(req.FilterId)
		if err != nil {
			resultErr := filterMutationStatus(err)
			logAuditOperationResult(audit, req.ProcessorId, false, resultErr, "chain_depth", 0)
			return nil, resultErr
		}

		logAuditOperationResult(audit, req.ProcessorId, true, nil,
			"hunters_updated", huntersUpdated,
			"chain_depth", 0)

		return &management.FilterUpdateResult{
			Success:        true,
			HuntersUpdated: huntersUpdated,
		}, nil
	}

	// Target is a downstream processor - need to route the request
	logger.Debug("Target is downstream processor, routing request",
		"target_processor_id", req.ProcessorId,
		"downstream_processor_id", routingDecision.DownstreamProcessorID,
		"chain_depth", routingDecision.Depth,
		"recommended_timeout", routingDecision.RecommendedTimeout)

	// Build processor path for chain error context
	processorPath := []string{p.config.ProcessorID}

	// Apply recommended timeout to context for this operation
	// Timeout scales with chain depth: 5s base + 500ms per hop
	timeoutCtx, cancel := context.WithTimeout(ctx, routingDecision.RecommendedTimeout)
	defer cancel()

	// Forward request using downstream manager (handles chain error wrapping)
	result, err := p.downstreamManager.ForwardDeleteFilter(
		timeoutCtx,
		routingDecision.DownstreamProcessorID,
		req,
		processorPath,
		p.config.ProcessorID,
	)
	if err != nil {
		logAuditOperationResult(audit, req.ProcessorId, false, err,
			"reason", "forward_failed",
			"downstream_processor_id", routingDecision.DownstreamProcessorID,
			"chain_depth", routingDecision.Depth)
		// Convert ChainError to gRPC status if needed
		return nil, p.convertChainErrorToStatus(err)
	}

	logAuditOperationResult(audit, req.ProcessorId, true, nil,
		"hunters_updated", result.HuntersUpdated,
		"chain_depth", routingDecision.Depth)

	return result, nil
}

// GetFiltersFromProcessor retrieves filters from a specific processor (Management Service)
// Implements processor-scoped filter queries for multi-level management
func (p *Processor) GetFiltersFromProcessor(ctx context.Context, req *management.ProcessorFilterQuery) (*management.FilterResponse, error) {
	// Extract audit context for logging
	audit := extractAuditContext(ctx, "GetFilters")

	// Log operation start
	logAuditOperationStart(audit, req.ProcessorId,
		"hunter_id", req.HunterId)

	// Use proxy manager to determine routing
	routingDecision, err := p.proxyManager.RouteToProcessor(ctx, req.ProcessorId)
	if err != nil {
		// RouteToProcessor returns gRPC status errors
		logAuditOperationResult(audit, req.ProcessorId, false, err, "reason", "routing_failed")
		return nil, err
	}

	// Check if target is local processor
	if routingDecision.IsLocal {
		// Handle locally
		logger.Debug("Target is local processor, handling directly")

		var filters []*management.Filter
		if req.HunterId == "" {
			// Return all filters for TUI/administrative queries
			filters = p.filterManager.GetAll()
		} else {
			// Return filters filtered by hunter capabilities and targeting
			filters = p.filterManager.GetForHunter(req.HunterId)
		}

		logAuditOperationResult(audit, req.ProcessorId, true, nil,
			"hunter_id", req.HunterId,
			"filter_count", len(filters),
			"chain_depth", 0)

		return &management.FilterResponse{
			Filters: filters,
		}, nil
	}

	// Target is a downstream processor - need to route the request
	logger.Debug("Target is downstream processor, routing request",
		"target_processor_id", req.ProcessorId,
		"downstream_processor_id", routingDecision.DownstreamProcessorID,
		"chain_depth", routingDecision.Depth,
		"recommended_timeout", routingDecision.RecommendedTimeout)

	// Verify authorization token if present
	if req.AuthToken != nil {
		// Convert protobuf token to internal type
		token, err := proxy.ConvertProtoToken(req.AuthToken)
		if err != nil {
			logAuditAuthFailure(audit, req.ProcessorId, "token_conversion_failed: "+err.Error(), routingDecision.Depth)
			logAuditOperationResult(audit, req.ProcessorId, false, err,
				"reason", "invalid_auth_token",
				"chain_depth", routingDecision.Depth)
			return nil, status.Errorf(codes.Unauthenticated, "invalid authorization token: %v", err)
		}

		// Verify token signature and expiration
		if err := p.proxyManager.VerifyAuthToken(token, req.ProcessorId); err != nil {
			logAuditAuthFailure(audit, req.ProcessorId, err.Error(), routingDecision.Depth)
			logAuditOperationResult(audit, req.ProcessorId, false, err,
				"reason", "auth_verification_failed",
				"issuer_id", req.AuthToken.IssuerId,
				"expires_at", token.ExpiresAt,
				"chain_depth", routingDecision.Depth)
			return nil, status.Errorf(codes.Unauthenticated, "authorization failed: %v", err)
		}

		logAuditAuthSuccess(audit, req.ProcessorId, req.AuthToken.IssuerId, routingDecision.Depth)
	}

	// Build processor path for chain error context
	processorPath := []string{p.config.ProcessorID}

	// Apply recommended timeout to context for this operation
	// Timeout scales with chain depth: 5s base + 500ms per hop
	timeoutCtx, cancel := context.WithTimeout(ctx, routingDecision.RecommendedTimeout)
	defer cancel()

	// Forward request using downstream manager (handles chain error wrapping)
	result, err := p.downstreamManager.ForwardGetFilters(
		timeoutCtx,
		routingDecision.DownstreamProcessorID,
		req,
		processorPath,
		p.config.ProcessorID,
	)
	if err != nil {
		logAuditOperationResult(audit, req.ProcessorId, false, err,
			"reason", "forward_failed",
			"downstream_processor_id", routingDecision.DownstreamProcessorID,
			"chain_depth", routingDecision.Depth)
		// Convert ChainError to gRPC status if needed
		return nil, p.convertChainErrorToStatus(err)
	}

	logAuditOperationResult(audit, req.ProcessorId, true, nil,
		"hunter_id", req.HunterId,
		"filter_count", len(result.Filters),
		"chain_depth", routingDecision.Depth)

	return result, nil
}

// RequestAuthToken issues an authorization token for proxied operations.
// The token is signed by this processor and can be verified by downstream processors.
// Tokens are valid for 5 minutes and authorize operations on the specified target processor.
func (p *Processor) RequestAuthToken(ctx context.Context, req *management.AuthTokenRequest) (*management.AuthorizationToken, error) {
	// Extract audit context for logging
	audit := extractAuditContext(ctx, "RequestAuthToken")

	// Log operation start
	logAuditOperationStart(audit, req.TargetProcessorId)

	// Issue token via proxy manager
	token, err := p.proxyManager.IssueAuthToken(req.TargetProcessorId)
	if err != nil {
		logger.Error("Failed to issue authorization token",
			"error", err,
			"target_processor_id", req.TargetProcessorId,
			"requester_addr", audit.RemoteAddr,
			"requester_cn", audit.CommonName)
		logAuditOperationResult(audit, req.TargetProcessorId, false, err,
			"reason", "token_issuance_failed")
		return nil, status.Errorf(codes.Internal, "failed to issue authorization token: %v", err)
	}

	// Log successful token issuance
	logger.Info("Issued authorization token",
		"target_processor_id", req.TargetProcessorId,
		"requester_addr", audit.RemoteAddr,
		"requester_cn", audit.CommonName,
		"expires_at", token.ExpiresAt)

	logAuditOperationResult(audit, req.TargetProcessorId, true, nil,
		"expires_at", token.ExpiresAt.Unix())

	// Convert internal token to protobuf format
	// TODO: Get processor chain from topology cache for auditing
	protoToken := proxy.ConvertToProtoToken(token, p.config.ProcessorID, []string{})

	return protoToken, nil
}

// SubscribePackets allows TUI/monitoring clients to subscribe to packet streams.
//
// SECURITY NOTE: Subscriber authentication relies on the gRPC server's TLS configuration.
//   - When TLSClientAuth=true (mutual TLS): Subscribers must present valid client certificates.
//     This provides strong authentication and is REQUIRED for production deployments.
//   - When TLSClientAuth=false: Any network client can subscribe and view packet data.
//     This is INSECURE and should only be used in trusted development environments.
//   - When TLSEnabled=false: All traffic is unencrypted and unauthenticated (CRITICAL risk).
//
// For production deployments, set LIPPYCAT_PRODUCTION=true to enforce mutual TLS.
func (p *Processor) SubscribePackets(req *data.SubscribeRequest, stream data.DataService_SubscribePacketsServer) error {
	bits, err := packetwire.NegotiateLinkTypeBits(req.RawLinkTypeBits, packetwire.FullLinkTypeBits)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	profile, err := packetwire.NegotiatePacketViewProfile(req.PacketViewProfile, packetwire.OriginalPacketViewProfile)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	offline, err := packetwire.NegotiateOfflineProvenanceVersion(req.OfflineProvenanceVersion, packetwire.OfflineProvenanceVersion)
	if err != nil || offline != 0 && profile != packetwire.OriginalPacketViewProfile {
		return status.Error(codes.InvalidArgument, "offline provenance requires original packet view")
	}

	clientID := req.ClientId
	if clientID == "" {
		nextID := p.subscriberManager.NextID()
		clientID = fmt.Sprintf("subscriber-%d", nextID)
	}

	// Check subscriber limit to prevent DoS
	if p.subscriberManager.CheckLimit() {
		count := p.subscriberManager.Count()
		logger.Warn("Subscriber limit reached, rejecting new subscriber",
			"client_id", clientID,
			"current_subscribers", count,
			"max_subscribers", p.config.MaxSubscribers)
		return status.Errorf(codes.ResourceExhausted,
			"maximum number of subscribers (%d) reached", p.config.MaxSubscribers)
	}
	if !p.subscriptionLimit.acquire() {
		return status.Errorf(codes.ResourceExhausted,
			"maximum number of subscribers (%d) reached", p.config.MaxSubscribers)
	}
	defer p.subscriptionLimit.release()

	// Compile BPF filter if specified
	var bpfFilter *BPFFilter
	if req.BpfFilter != "" {
		var err error
		bpfFilter, err = NewBPFFilter(req.BpfFilter)
		if err != nil {
			logger.Warn("Invalid BPF filter expression",
				"client_id", clientID,
				"filter", req.BpfFilter,
				"error", err)
			return status.Errorf(codes.InvalidArgument, "invalid BPF filter: %v", err)
		}
		logger.Info("BPF filter compiled for subscriber",
			"client_id", clientID,
			"filter", req.BpfFilter)
	}

	// Store hunter subscription filter for this client
	// has_hunter_filter = false: subscribe to all hunters (default/backward compatibility)
	// has_hunter_filter = true + empty list: subscribe to no hunters (explicit opt-out)
	// has_hunter_filter = true + non-empty list: subscribe to specified hunters only
	if req.HasHunterFilter {
		p.subscriberManager.SetFilter(clientID, req.HunterIds)
		if len(req.HunterIds) > 0 {
			logger.Info("New packet subscriber with hunter filter",
				"client_id", clientID,
				"subscribed_hunters", req.HunterIds)
		} else {
			logger.Info("New packet subscriber (no hunters - empty filter)",
				"client_id", clientID)
		}
	} else {
		logger.Info("New packet subscriber (all hunters - no filter)", "client_id", clientID)
	}

	// Register eligibility before queue acceptance for optional per-subscriber
	// duplicate suppression. Stream filtering remains the final verification.
	if bpfFilter != nil {
		p.subscriberManager.SetPacketEligibility(clientID, bpfFilter.Match)
	}
	// Create channel for this subscriber
	subChan := p.subscriberManager.Add(clientID)

	// Cleanup on disconnect
	defer func() {
		p.subscriberManager.Remove(clientID)
		logger.Info("Packet subscriber disconnected", "client_id", clientID)
	}()

	// Stream packets to client
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case batch, ok := <-subChan:
			if !ok {
				return nil
			}

			// Filter by hunter IDs if filter is explicitly set
			// has_hunter_filter = false: send all packets (no filter)
			// has_hunter_filter = true + empty list: send no packets (explicit opt-out)
			// has_hunter_filter = true + non-empty list: send only matching packets
			if req.HasHunterFilter {
				if len(req.HunterIds) == 0 {
					// Empty filter = subscribe to no hunters, don't send this packet
					continue
				}

				// Non-empty filter = check if this hunter matches
				found := false
				for _, hunterID := range req.HunterIds {
					if batch.HunterId == hunterID {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}

			if err := packetwire.ValidateBatchLinkTypes(batch, bits); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}

			if err := packetwire.ValidateBatchRepresentations(batch, profile, offline); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}

			// Apply BPF filter if specified
			if bpfFilter != nil {
				batch = bpfFilter.FilterBatch(batch)
				if batch == nil {
					// All packets filtered out, skip this batch
					continue
				}
			}

			if err := stream.Send(batch); err != nil {
				logger.Error("Failed to send batch to subscriber", "error", err, "client_id", clientID)
				return err
			}
		}
	}
}

// SubscribeCorrelatedCalls streams correlated call updates to monitoring clients (Data Service)
func (p *Processor) SubscribeCorrelatedCalls(req *data.SubscribeRequest, stream data.DataService_SubscribeCorrelatedCallsServer) error {
	if !p.packetMonitoringAllowed() {
		<-stream.Context().Done()
		return nil
	}
	p.callCompositionMu.Lock()
	if p.preparedCallsPrivate || p.preparedExternalCalls {
		p.callCompositionMu.Unlock()
		return status.Error(codes.FailedPrecondition, "prepared file call status has no negotiated external profile")
	}
	p.correlatedCallSubscribers.Add(1)
	p.callCompositionMu.Unlock()
	defer p.correlatedCallSubscribers.Add(-1)
	clientID := req.ClientId
	if clientID == "" {
		clientID = fmt.Sprintf("correlation-subscriber-%d", time.Now().UnixNano())
	}

	logger.Info("New correlated calls subscriber", "client_id", clientID)

	// Create a ticker to send periodic updates
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	// Send initial snapshot of all correlated calls
	calls, err := p.correlatedCallSnapshot()
	if err != nil {
		return err
	}
	for _, call := range calls {
		update := correlatedCallToProto(call)
		if err := stream.Send(update); err != nil {
			logger.Error("Failed to send initial correlated call", "client_id", clientID, "error", err)
			return err
		}
	}

	logger.Info("Sent initial correlated calls", "client_id", clientID, "count", len(calls))

	// Stream periodic updates
	for {
		select {
		case <-stream.Context().Done():
			logger.Debug("SubscribeCorrelatedCalls: stream context cancelled", "client_id", clientID)
			return nil
		case <-ticker.C:
			// Send updated state for all active calls
			calls, err := p.correlatedCallSnapshot()
			if err != nil {
				return err
			}
			for _, call := range calls {
				update := correlatedCallToProto(call)
				if err := stream.Send(update); err != nil {
					logger.Error("Failed to send correlated call update", "client_id", clientID, "error", err)
					return err
				}
			}
		}
	}
}

// Snapshot admission shares the file-owner publication barrier. Private and
// reliable file composition retain their existing refusal. The ordinary live
// view excludes best-effort file owners, whose exact times have no legacy wire
// representation.
func (p *Processor) correlatedCallSnapshot() ([]*CorrelatedCall, error) {
	p.callCompositionMu.Lock()
	defer p.callCompositionMu.Unlock()
	if p.preparedCallsPrivate || p.preparedExternalCalls {
		return nil, status.Error(codes.FailedPrecondition, "prepared file call status has no negotiated external profile")
	}
	return p.callCorrelator.getCorrelatedCalls(true), nil
}

// Helper functions

// buildTLSCredentials creates TLS credentials for gRPC server
func (p *Processor) buildTLSCredentials() (credentials.TransportCredentials, error) {
	return tlsutil.BuildServerCredentials(tlsutil.ServerConfig{
		CertFile:   p.config.TLSCertFile,
		KeyFile:    p.config.TLSKeyFile,
		CAFile:     p.config.TLSCAFile,
		ClientAuth: p.config.TLSClientAuth,
	})
}

// convertChainErrorToStatus converts a ChainError to a gRPC status error.
// If the error is not a ChainError, it returns the error wrapped in a standard status.
//
// This helper ensures that chain errors are properly converted with full context
// preserved in the gRPC error message.
func (p *Processor) convertChainErrorToStatus(err error) error {
	if err == nil {
		return nil
	}

	// Check if error is a ChainError
	if chainErr, ok := proxy.IsChainError(err); ok {
		// Convert using ChainError's GRPCStatus method
		return chainErr.GRPCStatus().Err()
	}

	// Not a ChainError, wrap in standard gRPC status
	// Try to preserve existing gRPC status code if present
	if st, ok := status.FromError(err); ok {
		return st.Err()
	}

	// Default to Internal error
	return status.Errorf(codes.Internal, "%v", err)
}

// correlatedCallToProto converts a CorrelatedCall to protobuf CorrelatedCallUpdate
func correlatedCallToProto(call *CorrelatedCall) *data.CorrelatedCallUpdate {
	// Convert call legs to protobuf
	legs := make([]*data.CallLegInfo, 0, len(call.CallLegs))
	for _, leg := range call.CallLegs {
		legInfo := &data.CallLegInfo{
			CallId:       leg.CallID,
			HunterId:     leg.HunterID,
			SrcIp:        leg.SrcIP,
			DstIp:        leg.DstIP,
			Method:       leg.Method,
			ResponseCode: leg.ResponseCode,
			PacketCount:  int32(leg.PacketCount),
			StartTimeNs:  leg.StartTime.UnixNano(),
			LastSeenNs:   leg.LastSeen.UnixNano(),
		}
		legs = append(legs, legInfo)
	}

	return &data.CorrelatedCallUpdate{
		CorrelationId: call.CorrelationID,
		TagPair:       call.TagPair[:],
		FromUser:      call.FromUser,
		ToUser:        call.ToUser,
		Legs:          legs,
		StartTimeNs:   call.StartTime.UnixNano(),
		LastSeenNs:    call.LastSeen.UnixNano(),
		State:         call.State.String(),
	}
}

// Audit logging helper functions

// auditContext extracts requester information from gRPC context for audit logging
type auditContext struct {
	RemoteAddr string
	CommonName string
	Operation  string
}

// extractAuditContext extracts audit information from gRPC context
func extractAuditContext(ctx context.Context, operation string) auditContext {
	audit := auditContext{
		Operation:  operation,
		RemoteAddr: "unknown",
		CommonName: "unknown",
	}

	// Extract peer information (remote address)
	if p, ok := peer.FromContext(ctx); ok {
		audit.RemoteAddr = p.Addr.String()

		// Extract TLS certificate info if present
		if tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			if len(tlsInfo.State.PeerCertificates) > 0 {
				cert := tlsInfo.State.PeerCertificates[0]
				audit.CommonName = cert.Subject.CommonName
			}
		}
	}

	return audit
}

// logAuditOperationStart logs the start of an audited operation
func logAuditOperationStart(audit auditContext, targetProcessorID string, additionalFields ...any) {
	fields := []any{
		"audit", "operation_start",
		"operation", audit.Operation,
		"requester_addr", audit.RemoteAddr,
		"requester_cn", audit.CommonName,
		"target_processor_id", targetProcessorID,
	}
	fields = append(fields, additionalFields...)
	logger.Info("AUDIT: Operation started", fields...)
}

// logAuditAuthSuccess logs successful authorization
func logAuditAuthSuccess(audit auditContext, targetProcessorID, issuerID string, chainDepth int32) {
	logger.Info("AUDIT: Authorization successful",
		"audit", "auth_success",
		"operation", audit.Operation,
		"requester_addr", audit.RemoteAddr,
		"requester_cn", audit.CommonName,
		"target_processor_id", targetProcessorID,
		"issuer_id", issuerID,
		"chain_depth", chainDepth)
}

// logAuditAuthFailure logs failed authorization
func logAuditAuthFailure(audit auditContext, targetProcessorID string, reason string, chainDepth int32) {
	logger.Warn("AUDIT: Authorization failed",
		"audit", "auth_failure",
		"operation", audit.Operation,
		"requester_addr", audit.RemoteAddr,
		"requester_cn", audit.CommonName,
		"target_processor_id", targetProcessorID,
		"reason", reason,
		"chain_depth", chainDepth)
}

// logAuditOperationResult logs the result of an audited operation
func logAuditOperationResult(audit auditContext, targetProcessorID string, success bool, err error, additionalFields ...any) {
	fields := []any{
		"audit", "operation_result",
		"operation", audit.Operation,
		"requester_addr", audit.RemoteAddr,
		"requester_cn", audit.CommonName,
		"target_processor_id", targetProcessorID,
		"success", success,
	}
	if err != nil {
		fields = append(fields, "error", err.Error())
	}
	fields = append(fields, additionalFields...)

	if success {
		logger.Info("AUDIT: Operation completed successfully", fields...)
	} else {
		logger.Warn("AUDIT: Operation failed", fields...)
	}
}

// radiusStreamSourceTrusted admits only direct sources whose origin ID is bound
// to a verified client certificate DNS SAN. Relayed origins require a separate
// trust policy; a peer-supplied batch ID or registration is not source proof.
func radiusStreamSourceTrusted(ctx context.Context, sourceID string) bool {
	remote, ok := peer.FromContext(ctx)
	if !ok || sourceID == "" {
		return false
	}
	tlsInfo, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.PeerCertificates) == 0 {
		return false
	}
	return tlsInfo.State.PeerCertificates[0].VerifyHostname(sourceID) == nil
}
