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

func (p *Processor) supportsOfflineTCPOriginals() bool {
	return p.upstreamManager == nil && !p.isLIEnabled() && !p.config.LIEnabled && !p.config.LIHandover.Enabled
}

func (p *Processor) supportsOfflineTCPReplayVersion(version uint32) bool {
	return packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(version) && (p.supportsOfflineTCPOriginals() ||
		p.supportsLiveFragmentPacketRelay() && p.upstreamManager.SupportsOfflineTCPOriginalsVersion(version))
}

func (p *Processor) supportsReliableOfflineTCPOriginals() bool {
	return p.supportsOfflineTCPOriginals() && p.packetCustody != nil
}

func (p *Processor) supportsReliableOfflineTCPPacketRelay() bool {
	// These profiles share the ordinary authenticated relay transport.
	// A committed upstream registration separately selects their versions.
	return p.supportsLiveFragmentPacketRelay()
}

func (p *Processor) supportsReliableOfflineTCPReplayRoute() bool {
	return p.supportsReliableOfflineTCPOriginals() ||
		p.supportsReliableOfflineTCPPacketRelay() && p.upstreamManager.SupportsReliableOfflineTCPOriginals()
}

func (p *Processor) supportsReliableOfflineTCPVersion(version uint32) bool {
	switch version {
	case packetwire.OfflineTCPOriginalsVersion:
		return p.supportsReliableOfflineTCPReplayRoute()
	case packetwire.OfflineTCPFragmentOriginalsVersion:
		return p.supportsReliableOfflineTCPOriginals()
	default:
		return false
	}
}

func (p *Processor) checkOfflineTCPRegistration(ctx context.Context, req *management.HunterRegistration, packetVersion, offline uint32, mode management.ForwardingMode) error {
	version := req.OfflineTcpOriginalsVersion
	if version == 0 {
		if req.ReliableOfflineTcpOriginals {
			return status.Error(codes.InvalidArgument, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
		}
		return nil
	}
	if !packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(version) ||
		packetVersion != streamregistration.Version || offline != packetwire.OfflineProvenanceVersion ||
		mode != management.ForwardingMode_FORWARDING_MODE_PACKETS ||
		version == packetwire.OfflineTCPFragmentOriginalsVersion && (req.LiveTcpOriginalsVersion != 0 || req.FragmentOriginalsVersion != 0 || req.LiveFragmentOriginalsVersion != 0) ||
		req.FragmentOriginalsVersion != 0 && (!req.ReliableOfflineTcpOriginals || !req.ReliableFragmentReplay) ||
		req.LiveFragmentOriginalsVersion != 0 && (!req.ReliableOfflineTcpOriginals || !req.ReliableLiveFragmentCapture) {
		return status.Error(codes.InvalidArgument, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if !radiusStreamSourceTrusted(ctx, req.HunterId) || len(lossPeerFingerprint(ctx)) == 0 {
		return status.Error(codes.Unauthenticated, "TCP SIP original registration must match the verified client certificate")
	}
	if req.ReliableOfflineTcpOriginals && !p.supportsReliableOfflineTCPVersion(version) ||
		!req.ReliableOfflineTcpOriginals && !p.supportsOfflineTCPReplayVersion(version) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	return nil
}

func (p *Processor) checkReliableOfflineTCPPolicy(batch *data.PacketBatch, bits uint32) error {
	if !p.supportsReliableOfflineTCPOriginals() {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	return checkOfflineTCPReplayBatch(batch, bits)
}

func (p *Processor) verifyReliableOfflineTCPBatch(batch *data.PacketBatch, bits uint32) error {
	return p.verifyReliableOfflineTCPBatchForVersion(batch, bits, packetwire.OfflineTCPOriginalsVersion)
}

func (p *Processor) verifyReliableOfflineTCPBatchForVersion(batch *data.PacketBatch, bits, version uint32) error {
	if !p.supportsReliableOfflineTCPOriginals() && (version != packetwire.OfflineTCPOriginalsVersion || !p.supportsReliableOfflineTCPPacketRelay()) {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if err := checkOfflineTCPReplayBatch(batch, bits); err != nil {
		return err
	}
	if err := grpcadapter.VerifyPacketBatchWithOfflineTCPOriginalsForVersion(batch, version); err != nil {
		return status.Errorf(codes.InvalidArgument, "invalid reliable TCP SIP original batch: %v", err)
	}
	return nil
}

func checkOfflineTCPReplayBatch(wire *data.PacketBatch, bits uint32) error {
	if signed := wire.GetSignedCapturePolicy(); len(signed) != 0 {
		policy, err := filterpolicy.DecodeSignedSnapshot(signed)
		if err != nil || policy.GetSnapshot().GetOwnerKind() == "li" {
			return status.Error(codes.PermissionDenied, "TCP SIP original replay requires an ordinary capture policy")
		}
	}
	if err := packetwire.ValidateBatchLinkTypes(wire, bits); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := learnedwire.ValidateBatchEvidence(wire, nil); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	for _, packet := range wire.Packets {
		if len(packet.GetCaptureSelectionProof()) != 0 {
			return status.Error(codes.FailedPrecondition, "TCP SIP original replay does not support signed packet selection")
		}
	}
	return nil
}

func (p *Processor) decodeOfflineTCPReplayBatch(wire *data.PacketBatch, bits, version uint32) (*source.PacketBatch, error) {
	if !p.supportsOfflineTCPOriginals() {
		return nil, status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if err := checkOfflineTCPReplayBatch(wire, bits); err != nil {
		return nil, err
	}
	batch, err := source.FromProtoBatchWithOfflineTCPOriginalsForVersionE(wire, version)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return batch, nil
}
