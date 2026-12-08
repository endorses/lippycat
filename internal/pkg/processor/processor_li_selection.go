//go:build (processor || tap || all) && li

package processor

import (
	"net"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capturegrant"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// validateLICaptureSelectionProof authenticates the original exact media rule,
// including its call incarnation, endpoints, issuer, source and capture interval.
// Opaque IDs alone never authorize packets on the local-selection path.
func (p *Processor) validateLICaptureSelectionProof(snapshot *management.PolicySnapshot, packet *data.CapturedPacket, hunterID string) ([]string, error) {
	capturedAt, err := packetwire.PacketOriginalCaptureTime(packet)
	if err != nil {
		return nil, li.ErrCaptureAuthority
	}
	return p.validateLICaptureSelectionProofAt(snapshot, packet, hunterID, capturedAt)
}

// validateLICaptureSelectionProofAt borrows an already checked physical time.
// Display snapshots carry that exact time directly; no UnixNano round trip may
// replace it with a wrapped or synthetic observation.
func (p *Processor) validateLICaptureSelectionProofAt(snapshot *management.PolicySnapshot, packet *data.CapturedPacket, hunterID string, capturedAt time.Time) ([]string, error) {
	if packet == nil || snapshot == nil || p.liManager == nil {
		return nil, li.ErrCaptureAuthority
	}
	if packet.LearnedCaptureEvidence != nil {
		proofs, err := capturedMediaProofs(packet)
		if err != nil {
			return nil, li.ErrCaptureAuthority
		}
		if len(proofs) == 0 {
			proofs = [][]byte{nil}
		}
		var verified []string
		seen := make(map[string]bool)
		for _, proof := range proofs {
			legacy := proto.Clone(packet).(*data.CapturedPacket)
			legacy.LearnedCaptureEvidence = nil
			legacy.CaptureSelectionProof = proof
			ids, err := p.validateLICaptureSelectionProofAt(snapshot, legacy, hunterID, capturedAt)
			if err != nil {
				return nil, err
			}
			for _, id := range ids {
				if !seen[id] {
					verified = append(verified, id)
					seen[id] = true
				}
			}
		}
		return verified, nil
	}
	authority, err := li.DecodeHandoverAuthority(snapshot.CaptureAuthority)
	if err != nil {
		return nil, err
	}
	local := make(map[string]bool)
	for _, g := range authority.Grants {
		if g.LocalOnly {
			local[g.FilterID] = true
		}
	}
	for _, id := range packet.DirectMatchedFilterIds {
		if local[id] {
			return nil, li.ErrCaptureAuthority
		}
	}
	if len(packet.CaptureSelectionProof) == 0 {
		for _, id := range capturePacketFilterIDs(packet) {
			if local[id] {
				return nil, li.ErrCaptureAuthority
			}
		}
		return nil, nil
	}
	if len(packet.CaptureSelectionProof) > filterpolicy.MaxSnapshotBytes || !packet.ObservationDomainKnown || p.sharedPolicy == nil {
		return nil, li.ErrCaptureAuthority
	}
	rule, decodeErr := filterpolicy.DecodeMediaRule(packet.CaptureSelectionProof)
	if decodeErr != nil {
		return nil, li.ErrCaptureAuthority
	}
	if err := p.sharedPolicy.state.Verifier().VerifyMediaRule(rule); err != nil {
		return nil, li.ErrCaptureAuthority
	}
	decoded, err := capturedMediaAnalysisPacket(packet)
	if err != nil {
		return nil, li.ErrCaptureAuthority
	}
	if err := capturegrant.ValidateRule(snapshot, rule, hunterID, packet.ObservationDomain, decoded, capturedAt); err != nil {
		return nil, li.ErrCaptureAuthority
	}
	ids, err := p.liManager.ValidateCaptureSelectionAuthority(snapshot.CaptureAuthority, snapshot.Filters, snapshot.SelectionGrants, rule.GetCall().GetSelectionGrants(), hunterID, packet.ObservationDomain, capturedAt, time.Now(), p.config.LIHandover)
	if err != nil {
		return nil, err
	}
	proven := make(map[string]bool, len(ids))
	for _, id := range ids {
		proven[id] = true
	}
	for _, id := range capturePacketFilterIDs(packet) {
		if local[id] && !proven[id] {
			return nil, li.ErrCaptureAuthority
		}
	}
	return ids, nil
}

// liDisplayCaptureTime validates the existing signed-nanosecond authority
// format without changing an exact native time. Unsupported times fail closed.
func liDisplayCaptureTime(packet *types.PacketDisplay) (time.Time, error) {
	if packet == nil || packet.Timestamp.IsZero() || !time.Unix(0, packet.Timestamp.UnixNano()).Equal(packet.Timestamp) {
		return time.Time{}, li.ErrCaptureAuthority
	}
	return packet.Timestamp, nil
}

// liSelectionCaptureAuthority repeats raw proof checks at delivery while allowing
// old capture leases to expire. Current task revocation/generation remains live.
func (p *Processor) liSelectionCaptureAuthority(packet *types.PacketDisplay, direct, inherited []string, encoded, proof []byte) (*li.HandoverAuthority, error) {
	if packet == nil {
		return nil, li.ErrCaptureAuthority
	}
	if len(proof) == 0 {
		return p.liPacketCaptureAuthority(packet, direct, inherited, encoded)
	}
	snapshot, err := p.verifiedLICaptureSnapshot(encoded)
	if err != nil {
		return nil, err
	}
	capturedAt, err := liDisplayCaptureTime(packet)
	if err != nil {
		return nil, err
	}
	raw := &data.CapturedPacket{Data: packet.RawData, LinkType: uint32(packet.LinkType), ObservationDomain: packet.ObservationDomain, ObservationDomainKnown: packet.ObservationDomainKnown, DirectMatchedFilterIds: direct, InheritedMatchedFilterIds: inherited, CaptureSelectionProof: proof}
	if packet.Original != nil || packet.ViewRecipe != nil {
		viewRecipe := packet.ViewRecipe
		if packet.Original != nil {
			value := packet.Original.Recipe()
			viewRecipe = &value
		}
		recipe, err := packetwire.RecipeToProto(*viewRecipe)
		if err != nil {
			return nil, err
		}
		raw.PacketViewRecipe = recipe
		raw.CaptureLength, raw.OriginalLength = uint32(len(packet.RawData)), uint32(len(packet.RawData))
		if packet.Original != nil {
			ci := packet.Original.CaptureInfo()
			raw.CaptureLength, raw.OriginalLength = uint32(ci.CaptureLength), uint32(ci.Length)
		}
	}
	ids, err := p.validateLICaptureSelectionProofAt(snapshot, raw, packet.NodeID, capturedAt)
	if err != nil {
		return nil, err
	}
	all := append(append(append([]string(nil), direct...), inherited...), ids...)
	if err := p.liManager.ValidateHandoverAuthority(snapshot.CaptureAuthority, snapshot.Filters, all, packet.NodeID, capturedAt, time.Now(), p.config.LIHandover); err != nil {
		return nil, err
	}
	return li.DecodeHandoverAuthority(snapshot.CaptureAuthority)
}

// processLocalLIPacketWithAdmissionAndDedup is called only after the internal
// pipeline established SourceLiveCapture and MediaSourceTrusted. Hunter-supplied
// source fields never select this adapter. Local observation is independent of
// the media-only authority exported to hunters.
func (p *Processor) processLocalLIPacketWithAdmissionAndDedup(packet *types.PacketDisplay, direct, inherited []string, admission *CallAdmission, observation *packetdedup.Observation) {
	p.processLIPacketWithCaptureOrigin(packet, nil, nil, admission, observation, true, nil)
}

func (p *Processor) localSIPSelection(packet *types.PacketDisplay) ([]string, *li.HandoverAuthority, bool) {
	if packet == nil || packet.VoIPData == nil || packet.VoIPData.IsRTP || p.filterManager == nil || p.liManager == nil || !packet.ObservationDomainKnown {
		return nil, nil, false
	}
	mapping, ok := p.mediaMapping(packet.NodeID, packet.Interface)
	if !ok || mapping.HunterDomain != mediaadmission.DomainID(packet.ObservationDomain) {
		return nil, nil, false
	}
	payload := packet.VoIPData.RawSIP
	if len(payload) == 0 {
		decoded := gopacket.NewPacket(packet.RawData, packet.LinkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		if packet.Original != nil || packet.ViewRecipe != nil {
			original, link, recipe := packet.RawData, packet.LinkType, packetview.Recipe{}
			if packet.ViewRecipe != nil {
				recipe = *packet.ViewRecipe
			}
			if packet.Original != nil {
				original, link, recipe = packet.Original.Data(), packet.Original.LinkType(), packet.Original.Recipe()
			}
			view, err := packetview.Apply(original, link, recipe)
			if err != nil {
				return nil, nil, false
			}
			decoded = view.Packet
		}
		switch transport := decoded.TransportLayer().(type) {
		case *layers.UDP:
			payload = transport.Payload
		case *layers.TCP:
			payload = transport.Payload
		default:
			return nil, nil, false
		}
	}
	event, err := sip.Parse(payload, sip.OptionsForEndpoints(packet.Timestamp, net.JoinHostPort(packet.SrcIP, packet.SrcPort), net.JoinHostPort(packet.DstIP, packet.DstPort)))
	if err != nil || event.CallID == "" || event.CallID != packet.VoIPData.CallID {
		return nil, nil, false
	}
	ids, authority, err := p.liManager.SelectLocalSIP(event, packet.NodeID)
	if err != nil || len(ids) == 0 {
		return nil, nil, false
	}
	return ids, authority, true
}
