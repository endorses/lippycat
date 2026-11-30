//go:build processor || tap || all

package processor

import (
	"context"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (p *Processor) supportsLiveFragmentIngress() bool {
	return !p.config.LIEnabled && p.supportsReliableFragmentCustody() && (p.upstreamManager == nil || p.upstreamManager.ForwardingEvents())
}

func (p *Processor) checkLiveFragmentRegistration(ctx context.Context, req *management.HunterRegistration, packetVersion, view, offline uint32) error {
	if req.LiveFragmentOriginalsVersion == 0 {
		return nil
	}
	if req.LiveFragmentOriginalsVersion != packetwire.LiveFragmentOriginalsVersion ||
		packetVersion != streamregistration.Version || view != packetwire.OriginalPacketViewProfile ||
		req.EventForwarding.GetRequestedMode() == management.ForwardingMode_FORWARDING_MODE_EVENTS ||
		offline != 0 || req.FragmentOriginalsVersion != 0 || req.FragmentViewRecipeVersion != 0 || req.ReliableFragmentReplay {
		return status.Error(codes.InvalidArgument, "live physical fragments require a versioned live packet registration and original packet view")
	}
	if !radiusStreamSourceTrusted(ctx, req.HunterId) || len(lossPeerFingerprint(ctx)) == 0 {
		return status.Error(codes.Unauthenticated, "live physical fragment registration must match verified client certificate")
	}
	if !p.supportsLiveFragmentIngress() {
		return status.Error(codes.FailedPrecondition, "live physical fragment ingress requires ordinary local packet output")
	}
	return nil
}

func (p *Processor) decodeLiveFragmentIngress(batch *data.PacketBatch, bits uint32) (*source.PacketBatch, error) {
	if len(batch.LearnedEvidenceVersions) != 0 {
		return nil, status.Error(codes.FailedPrecondition, "live physical fragment ingress cannot negotiate learned evidence after readiness")
	}
	if err := p.checkReliableFragmentCustodyPolicy(batch); err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	for _, packet := range batch.Packets {
		if packet == nil {
			return nil, status.Error(codes.InvalidArgument, "nil packet in live physical fragment batch")
		}
		if len(packet.CaptureSelectionProof) != 0 || packet.LearnedCaptureEvidence != nil {
			return nil, status.Error(codes.FailedPrecondition, "live physical fragment ingress does not support learned or signed packet selection evidence")
		}
		if sidecar := packet.LiveFragmentOriginals; sidecar != nil {
			if !p.supportsLiveFragmentIngress() {
				return nil, status.Error(codes.FailedPrecondition, "live physical fragment ingress requires ordinary local packet output")
			}
			if bits == packetwire.LegacyLinkTypeBits && sidecar.OriginalLinkType > 255 {
				return nil, status.Error(codes.FailedPrecondition, packetwire.ErrWideLinkTypeUnsupported.Error())
			}
		}
	}
	decoded, err := source.FromProtoBatchWithLiveFragmentOriginalsE(batch)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid live physical fragment batch: %v", err)
	}
	return decoded, nil
}
