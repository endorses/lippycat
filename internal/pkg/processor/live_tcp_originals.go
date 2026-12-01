//go:build processor || tap || all

package processor

import (
	"context"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (p *Processor) supportsLiveTCPOriginals() bool {
	return p.upstreamManager == nil && !p.isLIEnabled() && !p.config.LIEnabled && !p.config.LIHandover.Enabled
}

func (p *Processor) supportsBestEffortLiveTCPRoute() bool {
	return p.supportsLiveTCPOriginals() || p.supportsLiveFragmentPacketRelay()
}

func (p *Processor) supportsBestEffortLiveTCPVersion(version uint32) bool {
	switch version {
	case packetwire.LiveTCPOriginalsVersion:
		return p.supportsBestEffortLiveTCPRoute()
	case packetwire.LiveTCPFragmentOriginalsVersion:
		return p.supportsLiveTCPOriginals() || p.supportsLiveFragmentPacketRelay() && p.upstreamManager.SupportsBestEffortLiveTCPOriginalsVersion(version)
	default:
		return false
	}
}

func (p *Processor) supportsReliableLiveTCPIngress() bool {
	return p.supportsLiveTCPOriginals() && p.packetCustody != nil
}

func (p *Processor) supportsReliableLiveTCPRoute() bool {
	return p.supportsReliableLiveTCPIngress() || p.supportsLiveFragmentPacketRelay()
}

func (p *Processor) supportsReliableLiveTCPVersion(version uint32) bool {
	switch version {
	case packetwire.LiveTCPOriginalsVersion:
		return p.supportsReliableLiveTCPRoute()
	case packetwire.LiveTCPFragmentOriginalsVersion:
		return p.supportsReliableLiveTCPIngress() || p.supportsLiveFragmentPacketRelay() && p.upstreamManager.SupportsReliableLiveTCPOriginalsVersion(version)
	default:
		return false
	}
}

func (p *Processor) checkLiveTCPRegistration(ctx context.Context, req *management.HunterRegistration, packetVersion, view, offline uint32, mode management.ForwardingMode) error {
	version := req.LiveTcpOriginalsVersion
	if version == 0 {
		if req.ReliableLiveTcpCapture {
			return status.Error(codes.InvalidArgument, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
		}
		return nil
	}
	reliable := req.ReliableLiveTcpCapture
	if !packetwire.SupportsBestEffortLiveTCPOriginalsVersion(version) ||
		version == packetwire.LiveTCPFragmentOriginalsVersion && (offline != 0 || req.FragmentOriginalsVersion != 0 ||
			req.LiveFragmentOriginalsVersion != 0 || req.OfflineTcpOriginalsVersion != 0) ||
		packetVersion != streamregistration.Version ||
		view != packetwire.OriginalPacketViewProfile || !reliable && offline != 0 || mode != management.ForwardingMode_FORWARDING_MODE_PACKETS ||
		req.EventForwarding.GetRequestedMode() == management.ForwardingMode_FORWARDING_MODE_EVENTS ||
		req.FragmentOriginalsVersion != 0 && (!reliable || !req.ReliableFragmentReplay) ||
		req.LiveFragmentOriginalsVersion != 0 && (!reliable || !req.ReliableLiveFragmentCapture) ||
		req.OfflineTcpOriginalsVersion != 0 && (!reliable || !req.ReliableOfflineTcpOriginals) {
		return status.Error(codes.InvalidArgument, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if !radiusStreamSourceTrusted(ctx, req.HunterId) || len(lossPeerFingerprint(ctx)) == 0 {
		return status.Error(codes.Unauthenticated, "live TCP SIP original registration must match the verified client certificate")
	}
	if reliable && !p.supportsReliableLiveTCPVersion(version) || !reliable && !p.supportsBestEffortLiveTCPVersion(version) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	return nil
}

func (p *Processor) decodeLiveTCPIngress(batch *data.PacketBatch, version uint32) (*source.PacketBatch, error) {
	if !p.supportsLiveTCPOriginals() {
		return nil, status.Error(codes.FailedPrecondition, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
	}
	if err := checkLiveTCPIngressPolicy(batch); err != nil {
		return nil, err
	}
	decoded, err := source.FromProtoBatchWithLiveTCPOriginalsForVersionE(batch, version)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid live TCP SIP original batch: %v", err)
	}
	return decoded, nil
}

func verifyLiveTCPRelayBatchForVersion(batch *data.PacketBatch, version uint32) error {
	if err := checkLiveTCPIngressPolicy(batch); err != nil {
		return err
	}
	if err := grpcadapter.VerifyPacketBatchWithLiveTCPOriginalsForVersion(batch, version); err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid live TCP SIP original batch: %v", err)
	}
	return nil
}

func verifyReliableLiveTCPBatch(batch *data.PacketBatch, offline, fragments, liveFragments, offlineTCP, liveTCP uint32) error {
	if err := packetwire.ValidateDurablePacketBatchWithOriginals(batch, offline, fragments, liveFragments, offlineTCP, liveTCP); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	return verifyLiveTCPRelayBatchForVersion(batch, liveTCP)
}

func checkLiveTCPIngressPolicy(batch *data.PacketBatch) error {
	if batch.GetSequence() == 0 || batch.GetMonitorEventAnalysis() != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED {
		return status.Error(codes.InvalidArgument, "invalid live TCP SIP original data batch")
	}
	if signed := batch.GetSignedCapturePolicy(); len(signed) != 0 {
		policy, err := filterpolicy.DecodeSignedSnapshot(signed)
		if err != nil || policy.GetSnapshot().GetOwnerKind() == "li" {
			return status.Error(codes.PermissionDenied, "live TCP SIP originals require an ordinary capture policy")
		}
	}
	if len(batch.LearnedEvidenceVersions) != 0 {
		return status.Error(codes.FailedPrecondition, "live TCP SIP original streams do not negotiate learned evidence")
	}
	if err := learnedwire.ValidateBatchEvidence(batch, nil); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	for _, packet := range batch.Packets {
		if len(packet.GetCaptureSelectionProof()) != 0 {
			return status.Error(codes.FailedPrecondition, "live TCP SIP original streams do not support signed packet selection")
		}
	}
	return nil
}
