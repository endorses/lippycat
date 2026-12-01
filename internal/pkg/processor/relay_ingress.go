//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Registration ownership is checked separately by the exact stream contract.
func (p *Processor) relayOriginAuthorized(ctx context.Context, relayID, origin string) bool {
	return radiusStreamSourceTrusted(ctx, relayID) && slices.Contains(p.config.RelayOrigins[relayID], origin)
}

func normalizeRelayOrigins(config map[string][]string) (map[string][]string, error) {
	result := make(map[string][]string, len(config))
	for relay, origins := range config {
		if relay == "" || strings.ContainsAny(relay, " \t\r\n\x00*/\\") {
			return nil, fmt.Errorf("invalid delegated relay identity %q", relay)
		}
		if len(origins) == 0 {
			return nil, fmt.Errorf("relay %q has no delegated origins", relay)
		}
		seen := map[string]bool{}
		for _, origin := range origins {
			if origin == "" || strings.ContainsAny(origin, " \t\r\n\x00*/\\") {
				return nil, fmt.Errorf("invalid origin delegated to relay %q", relay)
			}
			if !seen[origin] {
				result[relay] = append(result[relay], origin)
				seen[origin] = true
			}
		}
	}
	return result, nil
}

// StreamRelayPackets authorizes the immediate processor and each original
// capture source separately. Direct StreamPackets admission is unchanged.
func (p *Processor) StreamRelayPackets(stream data.RelayDataService_StreamRelayPacketsServer) error {
	var detectionOwner string
	ctx := stream.Context()
	liveCtx := ctx
	open, err := stream.Recv()
	if err != nil {
		return err
	}
	if open.GetProtocolVersion() != 1 || open.GetRelayId() == "" || open.GetBatch() != nil || streamregistration.Packet.Presented(ctx) && len(open.ProtoReflect().GetUnknown()) != 0 {
		return status.Error(codes.InvalidArgument, "relay stream requires version 1 open without a packet batch")
	}
	relayID := open.GetRelayId()
	trusted := radiusStreamSourceTrusted(ctx, relayID)
	if !trusted && !streamregistration.Packet.Presented(ctx) {
		return status.Error(codes.Unauthenticated, "relay identity must match a verified client certificate")
	}
	if len(p.config.RelayOrigins[relayID]) == 0 {
		return status.Error(codes.PermissionDenied, "relay has no configured origin delegation")
	}
	receiptContract, contract, err := p.downstreamManager.PinPacketOpen(ctx, relayID, lossPeerFingerprint(ctx))
	if err != nil {
		return err
	}
	if !trusted {
		return status.Error(codes.Unauthenticated, "relay identity must match a verified client certificate")
	}
	liveVersion, liveOrigin := open.LiveFragmentOriginalsVersion, open.LiveFragmentOrigin
	tcpVersion := open.LiveTcpOriginalsVersion
	if liveVersion == 0 && liveOrigin != "" || tcpVersion == 0 && open.LiveTcpOrigin != "" {
		return status.Error(codes.InvalidArgument, "relay origin binding requires a live packet profile")
	}
	if liveVersion != 0 && tcpVersion != 0 {
		return status.Error(codes.InvalidArgument, "relay cannot combine live packet stream profiles")
	}
	if tcpVersion != 0 {
		liveOrigin = open.LiveTcpOrigin
	}
	live := liveVersion != 0 || tcpVersion != 0
	bits, err := packetwire.NegotiateLinkTypeBits(open.RawLinkTypeBits, contract.RawLinkTypeBits, packetwire.FullLinkTypeBits)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	profile, err := packetwire.NegotiatePacketViewProfile(open.PacketViewProfile, contract.PacketViewProfile, packetwire.OriginalPacketViewProfile)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if replay := open.BestEffortReplayOpen; replay != nil {
		if live || len(open.LearnedEvidenceVersions) != 0 {
			return status.Error(codes.InvalidArgument, "best-effort replay relay cannot combine stream profiles")
		}
		if _, err := packetwire.ValidateBestEffortReplayRelayOpen(replay); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if contract.BestEffortReplayRelayVersion != packetwire.BestEffortReplayRelayVersion || !streamregistration.Packet.Presented(ctx) ||
			profile != packetwire.OriginalPacketViewProfile || contract.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion || !p.supportsBestEffortReplayRelay() {
			return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineProvenanceUnsupported.Error())
		}
		if !p.relayOriginAuthorized(ctx, relayID, replay.Origin) {
			return status.Error(codes.PermissionDenied, "relay is not delegated this capture origin")
		}
		if version := replay.OfflineTcpOriginalsVersion; version != 0 &&
			(contract.OfflineTCPOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
				version == packetwire.OfflineTCPFragmentOriginalsVersion && !contract.BestEffortOfflineTCPOriginalsV2 ||
				!p.supportsOfflineTCPReplayVersion(version)) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
		}
		if p.upstreamManager == nil || p.upstreamManager.ForwardingEvents() {
			return p.streamRelayedBestEffortReplay(stream, replay, receiptContract, relayID, bits, open.RawLinkTypeBits)
		}
		return relayBestEffortReplay(p, stream, replay, bits, open.RawLinkTypeBits, receiptContract.Retired(), func(message *data.RelayPacketMessage) (*data.PacketBatch, error) {
			batch, err := packetwire.ValidateBestEffortReplayRelayBatchEnvelope(message, relayID)
			if err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			return batch, nil
		}, func(batch *data.PacketBatch, receivedAt time.Time) error {
			if err := p.downstreamManager.RecordPacketReceipt(ctx, relayID, receiptContract); err != nil {
				return replayRelayStatus(ctx, packetRegistrationRetired(ctx))
			}
			reportPacketBatchError(p.downstreamManager.RecordPacketBatchReport(ctx, relayID, receiptContract, batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, relayID, receivedAt, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, nil), receivedAt))
			return nil
		})
	}
	learnedEvidenceVersions := p.acceptLearnedEvidenceVersions(open.LearnedEvidenceVersions)
	var liveRelay upstream.LiveFragmentRelay
	if live {
		versionedView := streamregistration.Packet.Presented(ctx) && profile == packetwire.OriginalPacketViewProfile && len(open.LearnedEvidenceVersions) == 0
		if liveVersion != 0 && (liveVersion != packetwire.LiveFragmentOriginalsVersion || liveVersion != contract.BestEffortLiveFragmentOriginalsVersion || !versionedView) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrLiveFragmentOriginalsUnsupported.Error())
		}
		if tcpVersion != 0 && (!packetwire.SupportsBestEffortLiveTCPOriginalsVersion(tcpVersion) ||
			contract.BestEffortLiveTCPOriginalsVersion != packetwire.LiveTCPOriginalsVersion ||
			tcpVersion == packetwire.LiveTCPFragmentOriginalsVersion && !contract.BestEffortLiveTCPOriginalsV2 ||
			!versionedView || !p.supportsBestEffortLiveTCPVersion(tcpVersion)) {
			return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
		}
		if !p.relayOriginAuthorized(ctx, relayID, liveOrigin) {
			return status.Error(codes.PermissionDenied, "relay is not delegated this capture origin")
		}
		var closeRelay func()
		liveRelay, liveCtx, closeRelay, err = p.openLivePacketRelay(ctx, liveOrigin, receiptContract.Retired(), tcpVersion)
		if err != nil {
			return err
		}
		defer closeRelay()
		if liveRelay != nil {
			bits, err = packetwire.NegotiateLinkTypeBits(bits, liveRelay.RawLinkTypeBits())
			if err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
		}
		if err := p.downstreamManager.WithPacketCustodyRegistration(ctx, relayID, receiptContract, func() error { return nil }); err != nil {
			return packetRegistrationRetired(ctx)
		}
	}
	if err := confirmPacketStream(stream); err != nil {
		return err
	}
	recv, send, stop := packetStreamIO(liveCtx, receiptContract.Retired(), stream)
	defer stop()
	if err := send(&data.StreamControl{
		RawLinkTypeBits: packetwire.WireLinkTypeSelection(open.RawLinkTypeBits, bits), PacketViewProfile: profile,
		LearnedEvidenceVersions: learnedEvidenceVersions, FlowControl: p.flowController.Determine(),
		LiveFragmentOriginalsVersion: liveVersion, LiveTcpOriginalsVersion: tcpVersion,
	}); err != nil {
		return livePacketRelayError(liveCtx, err)
	}
	for {
		message, err := recv()
		receivedAt := time.Now()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			if liveRelay != nil && liveCtx.Err() != nil {
				return livePacketRelayError(liveCtx, err)
			}
			return err
		}
		if message.GetProtocolVersion() != 1 || message.GetRelayId() != relayID || message.GetBatch() == nil || message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 ||
			message.LiveFragmentOriginalsVersion != 0 || message.LiveFragmentOrigin != "" || message.LiveTcpOriginalsVersion != 0 || message.LiveTcpOrigin != "" || message.BestEffortReplayOpen != nil {
			return status.Error(codes.InvalidArgument, "relay stream identity or envelope changed")
		}
		if err := p.downstreamManager.WithPacketCustodyRegistration(ctx, relayID, receiptContract, func() error { return nil }); err != nil {
			return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "relay registration was replaced")
		}
		batch := message.GetBatch()
		if live && (batch.GetHunterId() != liveOrigin || len(message.LearnedEvidenceVersions) != 0 || len(message.ProtoReflect().GetUnknown()) != 0) {
			return status.Error(codes.InvalidArgument, "live packet relay origin or envelope changed")
		}
		if !slices.Contains(p.config.RelayOrigins[relayID], batch.GetHunterId()) {
			return status.Error(codes.PermissionDenied, "relay is not delegated this capture origin")
		}
		if p.filterProcessingBlocked() {
			return status.Error(codes.Unavailable, "filter policy is faulted")
		}
		if err := packetwire.ValidateBatchLinkTypes(batch, bits); err != nil {
			return status.Error(codes.FailedPrecondition, err.Error())
		}
		var internal *source.PacketBatch
		switch {
		case liveVersion != 0:
			if liveRelay == nil && !p.supportsLiveFragmentIngress() {
				return status.Error(codes.FailedPrecondition, packetwire.ErrLiveFragmentOriginalsUnsupported.Error())
			}
			internal, err = p.decodeLiveFragmentIngress(batch, bits)
			if err != nil {
				return err
			}
		case tcpVersion != 0:
			if liveRelay != nil {
				err = verifyLiveTCPRelayBatchForVersion(batch, tcpVersion)
			} else {
				internal, err = p.decodeLiveTCPIngress(batch, tcpVersion)
			}
			if err != nil {
				return err
			}
		default:
			if err := packetwire.ValidateBatchPacketViews(batch, profile); err != nil {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
			if err := learnedwire.ValidateBatchEvidence(batch, p.acceptLearnedEvidenceVersions(learnedEvidenceVersions)); err != nil {
				return status.Errorf(codes.FailedPrecondition, "relayed evidence contract: %v", err)
			}
			internal, err = source.FromProtoBatchE(batch)
			if err != nil {
				return status.Errorf(codes.InvalidArgument, "invalid relayed packet batch: %v", err)
			}
		}
		// A valid network batch is contact with this exact immediate relay,
		// including an empty batch. The preserved SourceID describes capture
		// provenance and cannot refresh a local same-ID origin registration.
		if err := p.downstreamManager.RecordPacketReceipt(stream.Context(), relayID, receiptContract); err != nil {
			if contextErr := stream.Context().Err(); contextErr != nil {
				return status.FromContextError(contextErr).Err()
			}
			return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "relay registration was replaced")
		}
		reportPacketBatchError(p.downstreamManager.RecordPacketBatchReport(stream.Context(), relayID, receiptContract, batchreport.New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, relayID, receivedAt, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil), receivedAt))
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
		// Verified relay-to-origin delegation establishes transport origin trust;
		// the normal RADIUS decoder and LI admission still validate each claim.
		if detectionOwner == "" {
			detectionOwner = p.nextEnrichmentOwner()
		}
		internal.DetectionOwner = detectionOwner
		internal.RADIUSSourceTrusted = true
		internal.MediaSourceTrusted = true
		if live {
			if err := p.processBatchChecked(internal); err != nil {
				return status.Errorf(codes.FailedPrecondition, "process relayed live packet batch: %v", err)
			}
		} else {
			p.processBatch(internal)
		}
		if p.filterProcessingBlocked() {
			return status.Error(codes.Unavailable, "filter policy is faulted")
		}
		if err := send(&data.StreamControl{AckSequence: batch.Sequence, FlowControl: p.flowController.Determine()}); err != nil {
			return err
		}
	}
}
