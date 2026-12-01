//go:build processor || tap || all

package processor

import (
	"context"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (p *Processor) supportsOfflineTCPOriginals() bool {
	return p.upstreamManager == nil && !p.isLIEnabled() && !p.config.LIEnabled && !p.config.LIHandover.Enabled
}

func (p *Processor) supportsOfflineTCPReplayRoute() bool {
	return p.supportsOfflineTCPOriginals() ||
		p.supportsLiveFragmentPacketRelay() && p.upstreamManager.SupportsOfflineTCPOriginals()
}

func (p *Processor) checkOfflineTCPRegistration(ctx context.Context, req *management.HunterRegistration, packetVersion, offline uint32, mode management.ForwardingMode) error {
	if req.OfflineTcpOriginalsVersion == 0 {
		return nil
	}
	if req.OfflineTcpOriginalsVersion != packetwire.OfflineTCPOriginalsVersion ||
		packetVersion != streamregistration.Version || offline != packetwire.OfflineProvenanceVersion ||
		mode != management.ForwardingMode_FORWARDING_MODE_PACKETS || req.FragmentOriginalsVersion != 0 || req.LiveFragmentOriginalsVersion != 0 {
		return status.Error(codes.InvalidArgument, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if !radiusStreamSourceTrusted(ctx, req.HunterId) || len(lossPeerFingerprint(ctx)) == 0 {
		return status.Error(codes.Unauthenticated, "TCP SIP original registration must match the verified client certificate")
	}
	if !p.supportsOfflineTCPReplayRoute() {
		return status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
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

func (p *Processor) decodeOfflineTCPReplayBatch(wire *data.PacketBatch, bits uint32) (*source.PacketBatch, error) {
	if !p.supportsOfflineTCPOriginals() {
		return nil, status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	if err := checkOfflineTCPReplayBatch(wire, bits); err != nil {
		return nil, err
	}
	batch, err := source.FromProtoBatchWithOfflineTCPOriginalsE(wire)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	return batch, nil
}
