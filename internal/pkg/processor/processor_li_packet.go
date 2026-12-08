//go:build processor || tap || all

package processor

import (
	"strconv"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket/layers"
)

// processBatchLIPacket preserves original packet identity while attaching only
// locally established capture ownership to the synchronous encoding boundary.
func (p *Processor) processBatchLIPacket(batch *source.PacketBatch, index int, pkt *data.CapturedPacket, admission *CallAdmission) {
	p.processBatchLI(batch, index, pkt, admission, false)
}

func (p *Processor) processBatchLISignalingPacket(batch *source.PacketBatch, index int, pkt *data.CapturedPacket) {
	p.processBatchLI(batch, index, pkt, nil, true)
}

func (p *Processor) processBatchLI(batch *source.PacketBatch, index int, pkt *data.CapturedPacket, admission *CallAdmission, signalingOnly bool) {
	display, signalingEvent, localObservation := p.batchLIPacket(batch, index, pkt, signalingOnly)
	if display == nil {
		return
	}
	logger.Info("LI processing packet with filter IDs",
		"filter_ids", pkt.MatchedFilterIds,
		"has_sip", pkt.Metadata != nil && pkt.Metadata.Sip != nil,
		"has_rtp", pkt.Metadata != nil && pkt.Metadata.Rtp != nil,
	)
	if pkt.Radius != nil {
		p.processLIRADIUSPacket(display, pkt, batch)
	} else {
		observation := p.packetDuplicateObservation(batch, index, "li")
		if localObservation && display.VoIPData != nil {
			p.processLocalLIPacketWithAdmissionAndDedup(display, nil, nil, admission, observation)
		} else {
			proof, err := capturedMediaProof(pkt)
			if err == nil {
				p.processLIPacketWithCaptureOrigin(display, liDirectFilterIDs(pkt), pkt.InheritedMatchedFilterIds, admission, observation, false, signalingEvent, batch.SignedCapturePolicy, proof)
			} else {
				logger.Warn("LI capture evidence rejected", "error", err)
			}
		}
	}
	if p.afterLIPacket != nil {
		p.afterLIPacket()
	}
}

func (p *Processor) batchLIPacket(batch *source.PacketBatch, index int, pkt *data.CapturedPacket, signalingOnly bool) (*types.PacketDisplay, *sip.Event, bool) {
	sipPacket := pkt.GetMetadata().GetSip() != nil && pkt.GetMetadata().GetRtp() == nil && pkt.Radius == nil
	localObservation := sipPacket && p.config.LIHandover.Enabled && p.config.LITaskFilterDistributionScope == "local_only" &&
		batch.MediaSourceTrusted && batch.Envelopes[index].Source.Kind == pipeline.SourceLiveCapture
	// Skip packets without matched filter IDs (not targeted by LI)
	if len(pkt.MatchedFilterIds) == 0 && pkt.Radius == nil && !(signalingOnly && localObservation) {
		return nil, nil, false
	}
	if signalingOnly && (!batch.MediaSourceTrusted || !sipPacket || pkt.GetMetadata().GetProtocol() == "RADIUS") {
		return nil, nil, false
	}
	if pkt.OfflineProvenance != nil {
		if _, err := packetwire.ValidateOfflinePacketProvenance(pkt); err != nil {
			logger.Warn("LI packet capture facts rejected", "error", err)
			return nil, nil, false
		}
	}
	capturedAt, err := packetwire.PacketOriginalCaptureTime(pkt)
	if err != nil {
		logger.Warn("LI physical capture time rejected", "error", err)
		return nil, nil, false
	}

	// Convert to PacketDisplay for LI processing
	display := types.PacketDisplay{
		Original:               batch.Envelopes[index].Original,
		Interface:              pkt.InterfaceName,
		ObservationDomain:      pkt.ObservationDomain,
		ObservationDomainKnown: pkt.ObservationDomainKnown,
		Timestamp:              capturedAt,
		RawData:                pkt.Data,
		LinkType:               layers.LinkType(pkt.LinkType),
		NodeID:                 batch.SourceID,
	}
	display.DeferredConsumerAdmission = batch.DeferredConsumerAdmission
	display.ReplayPass = batch.ReplayPass
	display.CaptureScope = p.rawCallScope(batch)
	var signalingEvent *sip.Event
	if pkt.Metadata != nil && pkt.Metadata.Sip != nil && pkt.Metadata.Sip.CallId != "" {
		display.CaptureCallKey = pkt.Metadata.Sip.CallId
		scope, _, err := p.callPacketScope(batch, index)
		if err != nil {
			logger.Warn("LI packet call namespace rejected", "error", err)
			return nil, nil, false
		}
		scope = p.scopeLegacyLiveCallKey(scope, pkt.Metadata.Sip.CallId)
		if scope != "" {
			display.CaptureCallKey = scopedCallKey(scope, pkt.Metadata.Sip.CallId)
		}
	}
	if pkt.Metadata != nil {
		display.SrcIP = pkt.Metadata.SrcIp
		display.DstIP = pkt.Metadata.DstIp
		display.Protocol = pkt.Metadata.Protocol
		display.SrcPort = strconv.FormatUint(uint64(pkt.Metadata.SrcPort), 10)
		display.DstPort = strconv.FormatUint(uint64(pkt.Metadata.DstPort), 10)

		// Convert protobuf SIP/RTP metadata to VoIPMetadata for LI encoding
		if pkt.Metadata.Rtp != nil {
			// RTP packet (may also have SIP metadata for CallID correlation)
			display.VoIPData = &types.VoIPMetadata{
				IsRTP:       true,
				SSRC:        pkt.Metadata.Rtp.Ssrc,
				PayloadType: uint8(pkt.Metadata.Rtp.PayloadType),
				SequenceNum: uint16(pkt.Metadata.Rtp.Sequence),
				Timestamp:   pkt.Metadata.Rtp.Timestamp,
			}
			// Copy CallID from SIP metadata if present (VoIP processor sets this for correlated RTP)
			if pkt.Metadata.Sip != nil {
				display.VoIPData.CallID = pkt.Metadata.Sip.CallId
			}
		} else if pkt.Metadata.Sip != nil {
			// SIP signaling packet
			metadata, parsed := sipMetadataForLI(pkt)
			display.VoIPData = metadata
			if len(display.VoIPData.RawSIP) == 0 {
				// A failed transport framing/parse is authoritative. Do not
				// let the encoder's legacy raw-frame scan recover a later
				// SIP-looking line from malformed or incomplete traffic.
				display.VoIPData = nil
			}
			if signalingOnly {
				if display.VoIPData == nil {
					return nil, nil, false
				}
				display.LISignalingOnly = true
				signalingEvent = &parsed
				metadata.Method, metadata.Status = parsed.Method, parsed.ResponseCode
				metadata.CSeqMethod, metadata.CSeqNumber = parsed.CSeqMethod, parsed.CSeqNumber
				metadata.ViaBranch, metadata.FromTag, metadata.ToTag = parsed.ViaBranch, parsed.FromTag, parsed.ToTag
				metadata.From, metadata.To, metadata.User = parsed.FromURI, parsed.ToURI, parsed.FromUser
				display.SrcIP, display.DstIP = parsed.SourceIP, parsed.DestinationIP
				display.SrcPort = strconv.FormatUint(uint64(parsed.SourcePort), 10)
				display.DstPort = strconv.FormatUint(uint64(parsed.DestinationPort), 10)
			}
		}
	}
	return &display, signalingEvent, localObservation
}

func liDirectFilterIDs(pkt *data.CapturedPacket) []string {
	if len(pkt.DirectMatchedFilterIds) == 0 && len(pkt.InheritedMatchedFilterIds) == 0 {
		// Legacy peers carry only the compatibility union. Treat it as
		// direct evidence; the LI boundary permits only media-safe IP/CIDR
		// filters for RTP and therefore still fails closed for identities.
		return pkt.MatchedFilterIds
	}
	return pkt.DirectMatchedFilterIds
}
