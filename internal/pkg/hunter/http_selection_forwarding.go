//go:build hunter || tap || all

package hunter

import (
	"sort"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"google.golang.org/protobuf/proto"
)

// selectedHTTPMetadata preserves the original flow while avoiding a typed
// transaction claim for an original owned by several completed messages.
func selectedHTTPMetadata(info capture.PacketInfo, metadata *data.PacketMetadata, ownerCount int) *data.PacketMetadata {
	if ownerCount != 1 {
		metadata = &data.PacketMetadata{}
	}
	flow, _ := protocolmeta.EnrichForReassembly(info.Packet)
	if flow == nil {
		return metadata
	}
	if metadata != nil {
		metadata = proto.Clone(metadata).(*data.PacketMetadata)
	} else {
		metadata = &data.PacketMetadata{}
	}
	metadata.SrcIp, metadata.DstIp = flow.SrcIp, flow.DstIp
	metadata.SrcPort, metadata.DstPort, metadata.Transport = flow.SrcPort, flow.DstPort, flow.Transport
	if ownerCount > 0 {
		metadata.Protocol = "HTTP"
	} else {
		metadata.Protocol = "TCP"
	}
	return metadata
}

func (p *HTTPPacketSelectionProvider) forwardSelectedHTTPPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection httpPacketSelection, guard func() bool, release func()) error {
	metadata = selectedHTTPMetadata(info, metadata, len(selection.owners))
	return p.publish(info, metadata, func(env *pipeline.PacketEnvelope) bool {
		if p.filter == nil || guard != nil && !guard() {
			return false
		}
		matched, direct, inherited := p.filter.currentHTTPPacketSelection(selection)
		if !matched {
			return false
		}
		env.LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(selection.direct), Owners: make([]pipeline.SelectionTokenSet, len(selection.owners))}
		for i, owner := range selection.owners {
			env.LocalSelection.Owners[i] = pipeline.SelectionTokenSet(owner)
		}
		env.LocalSelection = env.LocalSelection.Clone()
		if selection.unfiltered != ([32]byte{}) {
			if env.LocalSelection.Direct == nil {
				env.LocalSelection.Direct = make(pipeline.SelectionTokenSet)
			}
			env.LocalSelection.Direct[unfilteredSelection] = selection.unfiltered
		}
		ids := append(append([]string(nil), direct...), inherited...)
		sort.Strings(ids)
		env.MatchedFilterIDs = ids
		env.DirectMatchedFilterIDs, env.InheritedMatchedFilterIDs = direct, inherited
		if len(ids) > 0 {
			env.Stages = env.Stages.With(pipeline.StageFiltered)
		}
		return true
	}, release)
}
