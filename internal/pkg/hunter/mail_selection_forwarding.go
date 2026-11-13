//go:build hunter || tap || all

package hunter

import (
	"errors"
	"sort"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// forwardSelectedEmailPacket preserves capture-time selecting evidence until the
// producer seals custody. Ordinary predicate lifetimes never become signed
// capture artifacts or acquire authorization from transported metadata.
func (p *MailPacketSelectionProvider) forwardSelectedEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection mailPacketSelection, localGuard func() bool, release func()) error {
	protocol := "SMTP"
	if metadata.GetProtocol() == "POP3" || metadata.GetProtocol() == "IMAP" {
		protocol = metadata.GetProtocol()
	}
	// Singular completed metadata requires exactly one semantic owner. Raw IP
	// selection without an owner and shared originals carry flow metadata only.
	if len(selection.owners) != 1 {
		metadata = &data.PacketMetadata{}
	}
	flow, _ := protocolmeta.EnrichForReassembly(info.Packet)
	if flow != nil {
		if metadata != nil {
			metadata = proto.Clone(metadata).(*data.PacketMetadata)
		} else {
			metadata = &data.PacketMetadata{}
		}
		metadata.SrcIp, metadata.DstIp = flow.SrcIp, flow.DstIp
		metadata.SrcPort, metadata.DstPort, metadata.Transport = flow.SrcPort, flow.DstPort, flow.Transport
		metadata.Protocol = protocol
	}
	return p.publish(info, metadata, func(env *pipeline.PacketEnvelope) bool {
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
		if p.filter == nil || localGuard != nil && !localGuard() {
			return false
		}
		matched, direct, inherited := p.filter.currentMailPacketSelection(selection)
		if !matched {
			return false
		}
		ids := append(append([]string(nil), direct...), inherited...)
		sort.Strings(ids)
		env.MatchedFilterIDs = ids
		if len(ids) > 0 {
			env.Stages = env.Stages.With(pipeline.StageFiltered)
		}
		env.DirectMatchedFilterIDs = direct
		env.InheritedMatchedFilterIDs = inherited
		return true
	}, release)
}

// Native mail uses captured grouped selection. Legacy fallback interfaces are
// structurally required by the handler, but cannot reconstruct the selecting
// lifetimes lost by their caller. Refuse instead of taking a late snapshot.
var errMailCapturedSelectionRequired = errors.New("native mail forwarding requires captured selection proof; use the native grouped selection path")

func (p *MailPacketSelectionProvider) ForwardPacketWithMetadata(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType) error {
	return errMailCapturedSelectionRequired
}
func (p *MailPacketSelectionProvider) ForwardEmailPacket(capture.PacketInfo, *data.PacketMetadata) error {
	return errMailCapturedSelectionRequired
}
