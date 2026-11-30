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

func (p *Processor) supportsReliableLiveFragmentIngress() bool {
	return p.supportsLiveFragmentIngress() && p.packetCustody != nil && (p.upstreamManager == nil || !p.upstreamManager.Configured())
}

func (p *Processor) supportsReliableLiveFragmentRoute() bool {
	if p.supportsReliableLiveFragmentIngress() {
		return true
	}
	return p.supportsLiveFragmentPacketRelay()
}

func (p *Processor) supportsBestEffortLiveFragmentRoute() bool {
	return p.supportsLiveFragmentIngress() || p.supportsLiveFragmentPacketRelay()
}

func (p *Processor) supportsLiveFragmentPacketRelay() bool {
	return !p.config.LIEnabled && p.supportsReliableFragmentCustody() && p.upstreamManager != nil &&
		p.upstreamManager.Configured() && !p.upstreamManager.ForwardingEvents() &&
		p.config.TLSEnabled && p.config.TLSCertFile != "" && p.config.TLSKeyFile != ""
}

func (p *Processor) checkLiveFragmentRegistration(ctx context.Context, req *management.HunterRegistration, packetVersion, view, offline uint32) error {
	if req.LiveFragmentOriginalsVersion == 0 {
		if req.ReliableLiveFragmentCapture {
			return status.Error(codes.InvalidArgument, "reliable live physical fragments require a live fragment version")
		}
		return nil
	}
	if req.LiveFragmentOriginalsVersion != packetwire.LiveFragmentOriginalsVersion ||
		packetVersion != streamregistration.Version || view != packetwire.OriginalPacketViewProfile ||
		req.EventForwarding.GetRequestedMode() == management.ForwardingMode_FORWARDING_MODE_EVENTS ||
		!req.ReliableLiveFragmentCapture && (offline != 0 || req.FragmentOriginalsVersion != 0 || req.FragmentViewRecipeVersion != 0 || req.ReliableFragmentReplay) {
		return status.Error(codes.InvalidArgument, "live physical fragments require a versioned live packet registration and original packet view")
	}
	if !radiusStreamSourceTrusted(ctx, req.HunterId) || len(lossPeerFingerprint(ctx)) == 0 {
		return status.Error(codes.Unauthenticated, "live physical fragment registration must match verified client certificate")
	}
	if req.ReliableLiveFragmentCapture {
		if !p.supportsReliableLiveFragmentRoute() {
			return status.Error(codes.FailedPrecondition, "reliable live physical fragments require local custody or a compatible central receipt route")
		}
	} else if !p.supportsBestEffortLiveFragmentRoute() {
		return status.Error(codes.FailedPrecondition, "live physical fragment ingress requires ordinary local output or a compatible packet relay")
	}
	return nil
}

func (p *Processor) checkLiveFragmentIngressPolicy(batch *data.PacketBatch, bits uint32) error {
	if len(batch.LearnedEvidenceVersions) != 0 {
		return status.Error(codes.FailedPrecondition, "live physical fragment ingress cannot negotiate learned evidence after readiness")
	}
	if err := p.checkReliableFragmentCustodyPolicy(batch); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	for _, packet := range batch.Packets {
		if packet == nil {
			return status.Error(codes.InvalidArgument, "nil packet in live physical fragment batch")
		}
		if len(packet.CaptureSelectionProof) != 0 || packet.LearnedCaptureEvidence != nil {
			return status.Error(codes.FailedPrecondition, "live physical fragment ingress does not support learned or signed packet selection evidence")
		}
		if sidecar := packet.LiveFragmentOriginals; sidecar != nil {
			if bits == packetwire.LegacyLinkTypeBits && sidecar.OriginalLinkType > 255 {
				return status.Error(codes.FailedPrecondition, packetwire.ErrWideLinkTypeUnsupported.Error())
			}
		}
	}
	return nil
}

func (p *Processor) decodeLiveFragmentIngress(batch *data.PacketBatch, bits uint32) (*source.PacketBatch, error) {
	if err := p.checkLiveFragmentIngressPolicy(batch, bits); err != nil {
		return nil, err
	}
	decoded, err := source.FromProtoBatchWithLiveFragmentOriginalsE(batch)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid live physical fragment batch: %v", err)
	}
	return decoded, nil
}
