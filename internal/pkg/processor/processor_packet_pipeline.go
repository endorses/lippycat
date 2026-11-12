//go:build processor || tap || all

// Package processor - Packet Processing Pipeline
//
// This file contains the core packet processing logic for the processor:
//   - processBatch() - Main packet processing pipeline
//
// The processBatch() method processes packets in the following order:
//  1. Update hunter statistics
//  2. Queue to unified PCAP writer (async)
//  3. Increment packet counters
//  4. Enrich packets with protocol detection (if enabled)
//  5. Aggregate VoIP calls and correlate B2BUA calls (if VoIP aggregator enabled)
//  6. Aggregate DNS tunneling statistics from hunter-provided metadata
//  7. Process LI (Lawful Interception) if enabled (build tag: li)
//  8. Write per-call PCAP files (SIP and RTP separated, if enabled)
//  9. Write auto-rotating PCAP files for non-VoIP traffic (if enabled)
//  10. Forward to upstream processor (if hierarchical mode)
//  11. Broadcast to TUI subscribers (with per-subscriber buffering)
//  12. Inject to virtual interface (if enabled)
//
// Key Design Decisions:
//   - Non-blocking: All I/O operations are async (queues, channels, goroutines)
//   - Per-subscriber buffering: Slow TUI clients don't block hunters
//   - Separate VoIP handling: Per-call PCAP writer handles VoIP, auto-rotate handles non-VoIP
//   - Flow control: Based on processor state (PCAP queue), not subscriber drops
package processor

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// sipPayloadFromCapturedPacket returns exactly one complete SIP message from
// a decoded transport payload. In particular, it never searches IP or TCP
// headers for SIP text and never includes a following pipelined message.
func sipPayloadFromPacketView(pkt *data.CapturedPacket) []byte {
	analysis, err := packetwire.AnalysisCapturedPacket(pkt)
	if err != nil {
		return nil
	}
	return sipPayloadFromCapturedPacket(analysis.Data, layers.LinkType(analysis.LinkType))
}

func sipPayloadFromCapturedPacket(raw []byte, linkType layers.LinkType) []byte {
	packet := gopacket.NewPacket(raw, linkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	if packet.ErrorLayer() != nil {
		return nil
	}
	var payload []byte
	isTCP := false
	if tcp := packet.Layer(layers.LayerTypeTCP); tcp != nil {
		payload = tcp.LayerPayload()
		isTCP = true
	} else if udp := packet.Layer(layers.LayerTypeUDP); udp != nil {
		payload = udp.LayerPayload()
	}
	if len(payload) == 0 {
		return nil
	}
	// The SIP parser's supported message bound also prevents an unbounded
	// copy when a packet contains additional transport data.
	if len(payload) > sip.MaxMessageSize {
		payload = payload[:sip.MaxMessageSize]
	}
	// Synthetic TCP packets and UDP datagrams start at the SIP start line.
	// Permit bounded CRLF keepalives before a message, but no arbitrary scan
	// inside the transport payload.
	for bytes.HasPrefix(payload, []byte("\r\n")) {
		payload = payload[2:]
	}
	if bytes.HasPrefix(payload, []byte("\n")) {
		payload = payload[1:]
	}
	parsed, err := sip.Parse(payload, sip.ParseOptions{})
	if err != nil {
		return nil
	}
	if _, framed := parsed.Headers["content-length"]; isTCP && !framed {
		// Without Content-Length the end of a TCP SIP message is ambiguous.
		return nil
	}
	headerEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	separatorLength := 4
	if headerEnd < 0 {
		headerEnd = bytes.Index(payload, []byte("\n\n"))
		separatorLength = 2
	}
	if headerEnd < 0 {
		return nil
	}
	end := headerEnd + separatorLength + len(parsed.Body)
	if end > len(payload) {
		return nil
	}
	return append([]byte(nil), payload[:end]...)
}

func sipMetadataForLI(pkt *data.CapturedPacket) *types.VoIPMetadata {
	meta := pkt.Metadata.Sip
	voip := &types.VoIPMetadata{
		CallID:     meta.CallId,
		Method:     meta.Method,
		CSeqMethod: meta.CseqMethod,
		CSeqNumber: meta.CseqNumber,
		ViaBranch:  meta.ViaBranch,
		Status:     int(meta.ResponseCode),
		From:       meta.FromUri,
		To:         meta.ToUri,
		FromTag:    meta.FromTag,
		ToTag:      meta.ToTag,
		User:       meta.FromUser,
		RawSIP:     sipPayloadFromPacketView(pkt),
	}
	if len(voip.RawSIP) > 0 {
		parsed, err := sip.Parse(voip.RawSIP, sip.ParseOptions{})
		if err != nil || parsed.CallID == "" || parsed.CallID != meta.CallId {
			// Correlation must describe the message actually captured, rather
			// than an unverified metadata claim from a peer.
			voip.RawSIP = nil
		}
	}
	if meta.AccessNetworkInfo != nil {
		voip.AccessNetworkInfo = &types.AccessNetworkInfo{
			AccessType: meta.AccessNetworkInfo.AccessType,
			CellID:     meta.AccessNetworkInfo.CellId,
			BSSID:      meta.AccessNetworkInfo.Bssid,
			LocalIP:    meta.AccessNetworkInfo.LocalIp,
		}
	}
	voip.VisitedNetworkID = meta.VisitedNetworkId
	return voip
}

// processBatch processes a received packet batch using the source.PacketBatch abstraction.
// This supports both gRPC (distributed) and local (standalone tap) packet sources.
func (p *Processor) processBatch(batch *source.PacketBatch) {
	// Complete local lifecycle transitions after the processing attempt on every
	// exit path, including normalization/encoding failures.
	defer batch.ReleaseForwardingPayloads()
	defer batch.RunAfterProcess()
	// Local authority can change while the batch waits in the source queue.
	// Recheck before learned admission, analysis, PCAP, LI or downstream output.
	hadPackets := len(batch.Envelopes) > 0
	batch.RunBeforeProcess()
	if hadPackets && len(batch.Envelopes) == 0 {
		return
	}
	if p.filterProcessingBlocked() {
		return
	}

	p.validateLearnedBatch(batch)

	sourceID := batch.SourceID
	packetCount := uint64(len(batch.Envelopes))
	if p.hunterManager != nil && sourceID != "" && sourceID != "local" {
		p.hunterManager.UpdatePacketStats(sourceID, packetCount, batch.TimestampNs)
	}
	p.packetsReceived.Add(packetCount)
	p.observeSDPDiagnostics(batch)
	p.processMediaControl(batch)

	packetOutput := p.needsPacketOutput()
	if !packetOutput && !p.wantsEventAnalysis() {
		for index := range batch.Envelopes {
			p.advanceCallAnalysisObservation(batch, index)
			p.advanceCallCorrelationObservation(batch, index)
		}
		return
	}
	nativeInput := nativeEventBatch(batch)
	var protoBatch *data.PacketBatch
	var packets []*data.CapturedPacket
	var err error
	wireAvailable := true
	if nativeInput && !packetOutput {
		packets, err = nativeEventCarriers(batch, true)
	} else {
		protoBatch, err = batch.ToProtoBatchE()
		if err == nil {
			packets = protoBatch.Packets
		} else if nativeInput {
			// Wire timestamp bounds constrain packet sinks, not native event values.
			logger.Error("Failed to project normalized packet batch", "error", err, "source_id", sourceID, "sequence", batch.Sequence)
			wireAvailable = false
			packets, err = nativeEventCarriers(batch, true)
		}
	}
	if err != nil {
		logger.Error("Failed to prepare normalized packet batch", "error", err, "source_id", sourceID, "sequence", batch.Sequence)
		return
	}

	logger.Debug("Received packet batch",
		"source_id", sourceID,
		"sequence", batch.Sequence,
		"packets", len(packets))

	// Queue packets for async PCAP write if configured
	if wireAvailable && p.pcapWriter != nil {
		p.queueUnifiedPCAPPackets(batch, packets)
	}

	// Process TLS session keys from packets (for decryption support)
	if wireAvailable && p.tlsKeylogWriter != nil {
		for _, packet := range packets {
			if packet.TlsKeys != nil {
				p.tlsKeylogWriter.ProcessPacketKeys(packet)
			}
		}
	}

	// Enrich packets with protocol detection if enabled
	if p.enricher != nil {
		if err := p.enrichPacketBatch(batch, packets); err != nil {
			logger.Error("Failed to enrich scoped packet batch", "source_id", sourceID, "error", err)
			return
		}
	}

	if nativeInput {
		p.normalizeNativeRADIUS(batch, packets)
		if err := retainNativeEventAnnotations(batch, packets); err != nil {
			logger.Error("Failed to retain native analyzer annotations", "source_id", sourceID, "error", err)
			return
		}
		p.emitConsumerNativeProtocolEvents(batch)
	} else {
		p.normalizeRADIUS(sourceID, packets)
		p.emitConsumerProtocolEvents(batch, packets)
	}
	if !packetOutput || !wireAvailable {
		for index := range batch.Envelopes {
			p.advanceCallAnalysisObservation(batch, index)
			p.advanceCallCorrelationObservation(batch, index)
		}
		// Event forwarding and structured logs consume the analysis above. With
		// no packet output, avoid packet-only aggregation and serialization.
		return
	}

	// Aggregate VoIP call state from packet metadata
	callScope := p.rawCallScope(batch)
	callPackets := make([]*data.CapturedPacket, len(packets))
	for index, packet := range packets {
		callPackets[index] = scopedCallPacket(packet, callScope)
	}
	voipAllowed := make([]bool, len(packets))
	for index := range voipAllowed {
		voipAllowed[index] = !batch.Envelopes[index].CallLifecycleRejected
	}
	// Replay clocks may finalize a call at the next record. Transfer each
	// accepted record to its writer before exposing that later clock value.
	// LI replay is rejected at configuration time; its admission ordering stays
	// on the existing path below.
	earlyCallWrites := make([]bool, len(packets))
	writeReplayCallPacket := func(index int) {
		if !strings.HasPrefix(callScope, "replay/") || p.isLIEnabled() || p.sessionOutputManager == nil || !voipAllowed[index] {
			return
		}
		packet := callPackets[index]
		if packet.Metadata == nil || packet.Metadata.Sip == nil || packet.Metadata.Sip.CallId == "" || len(packet.Data) == 0 {
			return
		}
		earlyCallWrites[index] = true
		if err := p.writeConsumerSessionPacket(batch, index, packet, nil); err != nil && !errors.Is(err, errSessionOutputClosed) && !IsCallFinalized(err) {
			logger.Warn("Failed to write packet to call PCAP", "call_id", packets[index].Metadata.Sip.CallId, "error", err)
		}
	}
	if p.callAggregator != nil {
		for index, packet := range callPackets {
			p.advanceCallAnalysisObservation(batch, index)
			if !voipAllowed[index] {
				continue
			}
			if packet.Metadata != nil && (packet.Metadata.Sip != nil || packet.Metadata.Rtp != nil) {
				var claim *packetdedup.Claim
				if packet.Metadata.Sip != nil && packet.Metadata.Sip.CallId != "" {
					var include bool
					claim, include = p.beginPacketConsumer(batch, index, "analysis/calls/"+packet.Metadata.Sip.CallId)
					if !include {
						voipAllowed[index] = p.duplicateCallPacketAllowed(packet)
						writeReplayCallPacket(index)
						continue
					}
				}
				if p.sessionOutputManager != nil {
					if monitor, ok := p.sessionOutputManager.monitor.(*CallCompletionMonitor); ok {
						voipAllowed[index] = monitor.ProcessPacketScopedAnalysis(packet, sourceID, callScope)
					} else {
						p.callAggregator.ProcessPacketScopedAnalysis(packet, sourceID, callScope)
					}
				} else {
					p.callAggregator.ProcessPacketScopedAnalysis(packet, sourceID, callScope)
				}
				finishPacketConsumer(claim, voipAllowed[index])
			}
			writeReplayCallPacket(index)
		}
	}

	// Correlate SIP calls across B2BUA boundaries
	if p.callCorrelator != nil {
		for index, packet := range callPackets {
			p.advanceCallCorrelationObservation(batch, index)
			if !voipAllowed[index] {
				continue
			}
			if packet.Metadata != nil && packet.Metadata.Sip != nil && packet.Metadata.Sip.CallId != "" && packet.Metadata.Sip.FromTag != "" && packet.Metadata.Sip.ToTag != "" {
				claim, include := p.beginPacketConsumer(batch, index, "analysis/correlation")
				if !include {
					continue
				}
				p.callCorrelator.processPacketScoped(packet, sourceID, callScope)
				finishPacketConsumer(claim, true)
			}
		}
	}

	// Process LI (Lawful Interception) if enabled
	// This is a no-op if built without -tags li or if LI is not enabled
	packetAdmissions := make([]*CallAdmission, len(packets))
	if p.isLIEnabled() && p.sessionOutputManager != nil && p.sessionOutputManager.writer != nil && p.callLifecycle != nil {
		for index, packet := range packets {
			if !voipAllowed[index] {
				continue
			}
			if packet.Metadata == nil || packet.Metadata.Sip == nil || packet.Metadata.Sip.CallId == "" || len(packet.Data) == 0 {
				continue
			}
			admission, admissionErr := p.callLifecycle.Admit(callPackets[index].Metadata.Sip.CallId)
			if admissionErr == nil {
				packetAdmissions[index] = admission
			}
		}
		defer func() {
			for _, admission := range packetAdmissions {
				admission.Release()
			}
		}()
	}
	if p.isLIEnabled() {
		for index, pkt := range packets {
			if !voipAllowed[index] {
				continue
			}
			// Skip packets without matched filter IDs (not targeted by LI)
			if len(pkt.MatchedFilterIds) == 0 && pkt.Radius == nil {
				continue
			}
			logger.Info("LI processing packet with filter IDs",
				"filter_ids", pkt.MatchedFilterIds,
				"has_sip", pkt.Metadata != nil && pkt.Metadata.Sip != nil,
				"has_rtp", pkt.Metadata != nil && pkt.Metadata.Rtp != nil,
			)

			// Convert to PacketDisplay for LI processing
			display := types.PacketDisplay{
				Original:               batch.Envelopes[index].Original,
				Interface:              pkt.InterfaceName,
				ObservationDomain:      pkt.ObservationDomain,
				ObservationDomainKnown: pkt.ObservationDomainKnown,
				Timestamp:              time.Unix(0, pkt.TimestampNs),
				RawData:                pkt.Data,
				LinkType:               layers.LinkType(pkt.LinkType),
				NodeID:                 batch.SourceID,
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
					display.VoIPData = sipMetadataForLI(pkt)
					if len(display.VoIPData.RawSIP) == 0 {
						// A failed transport framing/parse is authoritative. Do not
						// let the encoder's legacy raw-frame scan recover a later
						// SIP-looking line from malformed or incomplete traffic.
						display.VoIPData = nil
					}
				}
			}

			// Use per-packet filter IDs for LI correlation
			directFilterIDs := pkt.DirectMatchedFilterIds
			if len(directFilterIDs) == 0 && len(pkt.InheritedMatchedFilterIds) == 0 {
				// Legacy peers carry only the compatibility union. Treat it as
				// direct evidence; the LI boundary permits only media-safe IP/CIDR
				// filters for RTP and therefore still fails closed for identities.
				directFilterIDs = pkt.MatchedFilterIds
			}
			if pkt.Radius != nil {
				p.processLIRADIUSPacket(&display, pkt, batch)
			} else {
				if p.config.LIHandover.Enabled && p.config.LITaskFilterDistributionScope == "local_only" && batch.MediaSourceTrusted && batch.Envelopes[index].Source.Kind == pipeline.SourceLiveCapture && display.VoIPData != nil && !display.VoIPData.IsRTP {
					p.processLocalLIPacketWithAdmissionAndDedup(&display, directFilterIDs, pkt.InheritedMatchedFilterIds, packetAdmissions[index], p.packetDuplicateObservation(batch, index, "li"))
				} else {
					proof, err := capturedMediaProof(pkt)
					if err == nil {
						p.processLIPacketWithAdmissionAndDedup(&display, directFilterIDs, pkt.InheritedMatchedFilterIds, packetAdmissions[index], p.packetDuplicateObservation(batch, index, "li"), batch.SignedCapturePolicy, proof)
					} else {
						logger.Warn("LI capture evidence rejected", "error", err)
					}
				}
			}
			if p.afterLIPacket != nil {
				p.afterLIPacket()
			}
		}
	}

	// Write VoIP packets to per-call PCAP files if configured
	// Writes separate SIP and RTP files for each call
	if p.sessionOutputManager != nil {
		for index, packet := range packets {
			if !voipAllowed[index] || earlyCallWrites[index] {
				continue
			}
			// Check if packet has SIP metadata with call-id
			if packet.Metadata != nil && packet.Metadata.Sip != nil && packet.Metadata.Sip.CallId != "" {
				callID := packet.Metadata.Sip.CallId
				// Admission and output ownership are independent of LI and other sinks.
				if len(packet.Data) > 0 {
					writeErr := p.writeConsumerSessionPacket(batch, index, callPackets[index], packetAdmissions[index])
					if writeErr != nil && !errors.Is(writeErr, errSessionOutputClosed) && !IsCallFinalized(writeErr) {
						logger.Warn("Failed to write packet to call PCAP",
							"call_id", callID,
							"error", writeErr)
					}
				}
			}
		}
	}
	for index, admission := range packetAdmissions {
		admission.Release()
		packetAdmissions[index] = nil
	}

	// Write non-VoIP packets to auto-rotating PCAP files if configured
	// Auto-rotates based on idle time, file size, and duration
	if p.autoRotatePcapWriter != nil {
		for index, packet := range packets {
			// Skip VoIP packets (they're handled by per-call writer)
			isVoIP := packet.Metadata != nil && (packet.Metadata.Sip != nil || packet.Metadata.Rtp != nil)
			if isVoIP {
				continue
			}

			// Write non-VoIP packet to auto-rotating PCAP
			if len(packet.Data) > 0 {
				claim, include := p.beginPacketConsumer(batch, index, "pcap/rotate")
				if !include {
					continue
				}
				timestamp := time.Unix(0, packet.TimestampNs)
				linkType := layers.LinkType(packet.LinkType)
				writeErr := p.autoRotatePcapWriter.WritePacket(timestamp, packet.Data, linkType, gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: int(packet.CaptureLength), Length: int(packet.OriginalLength)})
				finishPacketConsumer(claim, writeErr == nil)
				if writeErr != nil {
					logger.Warn("Failed to write packet to auto-rotate PCAP", "error", writeErr)
				}
			}
		}
	}

	forwardPackets := p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents()
	monitorPackets := p.hasPacketSubscribers()
	if forwardPackets || monitorPackets {
		if err := refreshEnvelopes(batch, packets); err != nil {
			logger.Error("Failed to retain processed packet metadata", "error", err, "source_id", batch.SourceID, "sequence", batch.Sequence)
			return
		}
		protoBatch, err = batch.ToProtoBatchE()
		if err != nil {
			logger.Error("Failed to encode processed packet batch", "error", err, "source_id", batch.SourceID, "sequence", batch.Sequence)
			return
		}
		if monitorPackets {
			protoBatch.MonitorEventAnalysis = data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED
			if p.wantsEventAnalysis() {
				protoBatch.MonitorEventAnalysis = data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_SERVER_PROVIDED
			}
			if p.packetDuplicates == nil {
				p.subscriberManager.Broadcast(protoBatch)
			} else {
				p.subscriberManager.BroadcastFiltered(protoBatch, func(clientID string, eligible *data.PacketBatch) (*data.PacketBatch, func(bool)) {
					return p.monitorConsumerPackets(batch, protoBatch.Packets, clientID, eligible)
				})
			}
		}
		if forwardPackets {
			p.forwardConsumerPackets(batch, protoBatch.Packets, protoBatch)
		}
	}

	// Inject packets to virtual interface if configured
	if p.vifManager != nil {
		// Convert packet batch to PacketDisplay for injection
		// We need to convert the protobuf packets to types.PacketDisplay format
		displayPackets := make([]types.PacketDisplay, 0, len(packets))
		for index, pkt := range packets {
			display := types.PacketDisplay{
				Original:               batch.Envelopes[index].Original,
				Interface:              pkt.InterfaceName,
				ObservationDomain:      pkt.ObservationDomain,
				ObservationDomainKnown: pkt.ObservationDomainKnown,
				Timestamp:              time.Unix(0, pkt.TimestampNs),
				RawData:                pkt.Data,                      // Raw packet bytes (includes Ethernet header if LinkType is Ethernet)
				LinkType:               layers.LinkType(pkt.LinkType), // Link layer type (Ethernet, Raw IP, etc.)
			}

			// Copy metadata if available
			if pkt.Metadata != nil {
				display.SrcIP = pkt.Metadata.SrcIp
				display.DstIP = pkt.Metadata.DstIp
				display.Protocol = pkt.Metadata.Protocol
			}

			if p.packetDuplicates != nil {
				if err := p.injectConsumerPacket(batch, index, display); err != nil {
					p.vifInjectionErrors.Add(1)
					logger.Warn("Failed to inject packet to virtual interface", "error", err)
				}
				continue
			}
			displayPackets = append(displayPackets, display)
		}

		// Inject batch (non-blocking)
		if p.packetDuplicates == nil {
			if err := p.vifManager.InjectPacketBatch(displayPackets); err != nil {
				p.vifInjectionErrors.Add(1)
				logger.Warn("Failed to inject packet batch to virtual interface", "error", err)
			}
		}
	}

}

// needsPacketProcessing is also used by local capture before protocol parsing.
// Explicit local outputs remain useful without an upstream connection.
func (p *Processor) needsPacketProcessing() bool {
	return p.mediaControl != nil || p.wantsEventAnalysis() || p.needsPacketOutput()
}

func (p *Processor) hasPacketSubscribers() bool {
	return p.packetMonitoringAllowed() && p.subscriberManager != nil && p.subscriberManager.Count() > 0
}

func (p *Processor) packetMonitoringAllowed() bool {
	return !p.monitorEventMode()
}

func (p *Processor) needsPacketOutput() bool {
	return (p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents()) ||
		(p.packetMonitoringAllowed() && p.correlatedCallSubscribers.Load() > 0) ||
		p.hasPacketSubscribers() || p.pcapWriter != nil || p.config.WriteFile != "" ||
		(p.sessionOutputManager != nil && p.sessionOutputManager.writer != nil) ||
		p.autoRotatePcapWriter != nil || p.vifManager != nil || p.tlsKeylogWriter != nil ||
		p.isLIEnabled() || p.commandExecutor.HasTunnelingCommand() || p.commandExecutor.HasVoipCommand()
}

// refreshEnvelopes retains metadata produced by protobuf-backed analyzers while
// preserving the normalized capture and source provenance as authoritative.
func refreshEnvelopes(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	if len(batch.Envelopes) != len(packets) {
		return fmt.Errorf("envelope count %d differs from projected packet count %d", len(batch.Envelopes), len(packets))
	}
	if nativeEventBatch(batch) {
		// Analyzer carriers are projections, never authority for native RADIUS or
		// its independent request timestamp. Re-import only semantic annotations.
		return retainNativeEventAnnotations(batch, packets)
	}
	for i, packet := range packets {
		current := batch.Envelopes[i]
		normalized, err := grpcadapter.FromCapturedPacket(packet, current.Source)
		if err != nil {
			return fmt.Errorf("normalize projected packet %d: %w", i, err)
		}
		current.RADIUS, current.RADIUSValidationError = normalized.RADIUS, normalized.RADIUSValidationError
		current.MatchedFilterIDs = normalized.MatchedFilterIDs
		current.DirectMatchedFilterIDs = normalized.DirectMatchedFilterIDs
		current.InheritedMatchedFilterIDs = normalized.InheritedMatchedFilterIDs
		current.Metadata = normalized.Metadata
		current.TLSKeys = normalized.TLSKeys
		current.Stages = current.Stages.With(pipeline.StageAnalyzed)
	}
	return nil
}
