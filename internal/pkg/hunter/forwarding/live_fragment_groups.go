//go:build hunter || all

package forwarding

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

func (m *Manager) liveFragmentPolicyCurrent(packet *pipeline.PacketEnvelope) bool {
	return !m.config.PreserveLiveFragmentOriginals || packet.FragmentOriginals == nil || m.config.LiveFragmentPolicyCurrent(packet.FragmentOriginals.PhysicalPolicyGeneration())
}

func encodeLiveFragmentBatch(batch *pipeline.PacketBatch, stream data.DataService_StreamPacketsClient) (*data.PacketBatch, error) {
	peer, ok := stream.(interface{ LiveFragmentOriginalsVersion() uint32 })
	if !ok || peer.LiveFragmentOriginalsVersion() != packetwire.LiveFragmentOriginalsVersion {
		return nil, packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	wire, err := grpcadapter.ToPacketBatchWithLiveFragmentOriginals(batch)
	if err != nil {
		return nil, err
	}
	if err := packetwire.ValidateBatchWithLiveFragmentOriginals(wire, packetwire.PeerPacketViewProfile(stream)); err != nil {
		return nil, err
	}
	return wire, nil
}

func (m *Manager) stripStaleLiveTCPOriginals(packet *pipeline.PacketEnvelope) {
	if !m.config.PreserveLiveTCPOriginals || packet.LiveTCPProvenance == nil ||
		m.config.LiveFragmentPolicyCurrent(packet.LiveTCPProvenance.PolicyGeneration) {
		return
	}
	packet.TCPOriginals = nil
	packet.TCPOriginalOrdinals = nil
	packet.LiveTCPProvenance = nil
}

func encodeLiveTCPBatch(batch *pipeline.PacketBatch, stream data.DataService_StreamPacketsClient) (*data.PacketBatch, error) {
	peer, ok := stream.(interface{ LiveTCPOriginalsVersion() uint32 })
	if !ok || peer.LiveTCPOriginalsVersion() != packetwire.LiveTCPOriginalsVersion {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	wire, err := grpcadapter.ToPacketBatchWithLiveTCPOriginals(batch)
	if err != nil {
		return nil, err
	}
	if err := packetwire.ValidateBatchWithLiveTCPOriginals(wire, packetwire.PeerPacketViewProfile(stream)); err != nil {
		return nil, err
	}
	return wire, nil
}
