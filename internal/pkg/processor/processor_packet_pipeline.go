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

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// sipFromPacketView parses SIP using its verified analysis bytes and endpoints.
func sipFromPacketView(pkt *data.CapturedPacket) ([]byte, sip.Event) {
	if pkt != nil && pkt.OfflineProvenance != nil {
		analysis, facts, err := packetwire.AnalysisPacketWithOfflineProvenance(pkt)
		if err != nil {
			return nil, sip.Event{}
		}
		return sipFromCapturedPacket(analysis.Data(), facts.Packet.EffectiveLinkType)
	}
	analysis, err := packetwire.AnalysisCapturedPacket(pkt)
	if err != nil {
		return nil, sip.Event{}
	}
	return sipFromCapturedPacket(analysis.Data, layers.LinkType(analysis.LinkType))
}

// sipFromCapturedPacket returns exactly one complete SIP message from a decoded
// transport payload. It never searches IP or TCP headers for SIP text or
// includes a following pipelined message.
func sipFromCapturedPacket(raw []byte, linkType layers.LinkType) ([]byte, sip.Event) {
	packet := gopacket.NewPacket(raw, linkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	if packet.ErrorLayer() != nil {
		return nil, sip.Event{}
	}
	var options sip.ParseOptions
	if nw := packet.NetworkLayer(); nw != nil {
		options.SourceIP, options.DestinationIP = nw.NetworkFlow().Src().String(), nw.NetworkFlow().Dst().String()
	}
	var payload []byte
	isTCP := false
	switch transport := packet.TransportLayer().(type) {
	case *layers.TCP:
		payload = transport.LayerPayload()
		options.SourcePort, options.DestinationPort = uint16(transport.SrcPort), uint16(transport.DstPort)
		isTCP = true
	case *layers.UDP:
		payload = transport.LayerPayload()
		options.SourcePort, options.DestinationPort = uint16(transport.SrcPort), uint16(transport.DstPort)
	}
	if len(payload) == 0 {
		return nil, sip.Event{}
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
	parsed, err := sip.Parse(payload, options)
	if err != nil {
		return nil, sip.Event{}
	}
	if _, framed := parsed.Headers["content-length"]; isTCP && !framed {
		// Without Content-Length the end of a TCP SIP message is ambiguous.
		return nil, sip.Event{}
	}
	headerEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	separatorLength := 4
	if headerEnd < 0 {
		headerEnd = bytes.Index(payload, []byte("\n\n"))
		separatorLength = 2
	}
	if headerEnd < 0 {
		return nil, sip.Event{}
	}
	end := headerEnd + separatorLength + len(parsed.Body)
	if end > len(payload) {
		return nil, sip.Event{}
	}
	return append([]byte(nil), payload[:end]...), parsed
}

func sipMetadataForLI(pkt *data.CapturedPacket) (*types.VoIPMetadata, sip.Event) {
	meta := pkt.Metadata.Sip
	raw, parsed := sipFromPacketView(pkt)
	if parsed.CallID == "" || parsed.CallID != meta.CallId {
		// Correlation must describe the message actually captured.
		raw = nil
	}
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
		RawSIP:     raw,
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
	return voip, parsed
}

// processBatch processes a received packet batch using the source.PacketBatch abstraction.
// This supports both gRPC (distributed) and local (standalone tap) packet sources.
func (p *Processor) processBatch(batch *source.PacketBatch) {
	if err := p.processBatchChecked(batch); err != nil {
		if hasNativePCAPOriginals(batch) {
			p.recordReplayPassFailure(err)
		}
		logger.Error("Packet processing attempt failed", "source_id", batch.SourceID, "sequence", batch.Sequence, "error", err)
	}
}

// processBatchChecked exposes refusal to durable custody so an accepted record
// cannot be checkpointed after conversion or consumer preparation failed.
func (p *Processor) processBatchChecked(batch *source.PacketBatch) error {
	return p.processBatchCheckedWithCalls(batch, nil)
}

func (p *Processor) processBatchCheckedWithCalls(batch *source.PacketBatch, capture *preparedCallCapture) error {
	var releaseCalls func()
	defer func() {
		if releaseCalls != nil {
			releaseCalls()
		}
	}()
	// Complete local lifecycle transitions after the processing attempt on every
	// exit path, including normalization/encoding failures.
	defer batch.ReleaseForwardingPayloads()
	defer batch.RunAfterProcess()
	// Local authority can change while the batch waits in the source queue.
	// Recheck before learned admission, analysis, PCAP, LI or downstream output.
	hadPackets := len(batch.Envelopes) > 0
	batch.RunBeforeProcess()
	if hadPackets && len(batch.Envelopes) == 0 {
		return nil
	}
	if p.filterProcessingBlocked() {
		return errors.New("packet processing is blocked")
	}
	var admissionErr error
	releaseCalls, admissionErr = p.admitPreparedCallBatch(batch, capture)
	if admissionErr != nil {
		return admissionErr
	}
	if batch.CallAnalysisOwner != "" {
		previous := batch.DetectionOwner
		batch.DetectionOwner = batch.CallAnalysisOwner
		defer func() { batch.DetectionOwner = previous }()
	}
	// The local profile is explicit. It is not a negotiated capability of packet
	// subscribers or upstream peers, and must never be stripped for those sinks.
	if batch.OfflineProvenanceVersion != 0 && (p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents()) {
		return packetwire.ErrOfflineProvenanceUnsupported
	}
	if batch.HasLiveTransportFragments() && !p.supportsLiveFragmentIngress() {
		return packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	if batch.HasLiveTransportTCPOriginals() && !p.supportsLiveTCPOriginals() {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	var preparedProjection *data.PacketBatch
	refreshPrepared := false
	eventAnalysis := p.wantsEventAnalysis()
	if batch.OfflineProvenanceVersion != 0 {
		var err error
		preparedProjection, err = p.prepareProcessingProjection(batch, eventAnalysis)
		if err != nil {
			return err
		}
		for _, envelope := range batch.Envelopes {
			refreshPrepared = refreshPrepared || envelope.LearnedCaptureEvidence != nil
		}
	}

	p.validateLearnedBatch(batch)
	if refreshPrepared {
		var err error
		preparedProjection, err = p.prepareProcessingProjection(batch, eventAnalysis)
		if err != nil {
			return err
		}
	}

	sourceID := batch.SourceID
	packetCount := uint64(len(batch.Envelopes))
	// Processing can run long after receipt, including local durable replay and
	// batches queued under a replaced registration. Only transport ingress may
	// update the exact current peer's contact time and accepted-product count.
	p.recordProcessedPacketProducts(packetCount)
	p.observeSDPDiagnostics(batch)
	p.processMediaControl(batch)

	packetOutput := p.needsPacketOutput()
	if !packetOutput && !eventAnalysis {
		for index := range batch.Envelopes {
			p.advanceCallAnalysisObservation(batch, index)
			p.advanceCallCorrelationObservation(batch, index)
		}
		return nil
	}
	nativeInput := nativeEventBatch(batch)
	var protoBatch *data.PacketBatch
	var packets []*data.CapturedPacket
	var err error
	wireAvailable := true
	if preparedProjection != nil {
		protoBatch, packets = preparedProjection, preparedProjection.Packets
	} else if nativeInput && !packetOutput {
		packets, err = nativeEventCarriers(batch, true)
	} else {
		protoBatch, err = batch.ToProcessingProtoBatchE()
		if err == nil {
			packets = protoBatch.Packets
		} else if nativeInput {
			// Do not silently drop native physical output when the ordinary
			// packet projection cannot be represented.
			if hasNativePCAPOriginals(batch) {
				return fmt.Errorf("prepare native original output: %w", err)
			}
			// Wire timestamp bounds constrain packet sinks, not native event values.
			logger.Error("Failed to project normalized packet batch", "error", err, "source_id", sourceID, "sequence", batch.Sequence)
			wireAvailable = false
			packets, err = nativeEventCarriers(batch, true)
		}
	}
	if err != nil {
		logger.Error("Failed to prepare normalized packet batch", "error", err, "source_id", sourceID, "sequence", batch.Sequence)
		return fmt.Errorf("prepare normalized packet batch: %w", err)
	}

	logger.Debug("Received packet batch",
		"source_id", sourceID,
		"sequence", batch.Sequence,
		"packets", len(packets))
	callScopes, callOwners, err := p.prepareCallPacketScopes(batch)
	if err != nil {
		return err
	}

	// Enrich packets with protocol detection if enabled
	if p.enricher != nil {
		if err := p.enrichPacketBatch(batch, packets); err != nil {
			logger.Error("Failed to enrich scoped packet batch", "source_id", sourceID, "error", err)
			return fmt.Errorf("enrich scoped packet batch: %w", err)
		}
	}
	// File call owners require a joined session lifecycle before they can share
	// the live call registries. Keep unsupported attempts visible and retryable.
	if packetOutput && batch.OfflineProvenanceVersion != 0 && batch.CallAnalysisOwner == "" {
		for _, packet := range packets {
			if packet.OfflineProvenance != nil && packet.Metadata != nil && (packet.Metadata.Sip != nil || packet.Metadata.Rtp != nil) {
				return errors.New("file packet call processing requires an owned replay lifecycle")
			}
		}
	}
	// Preparation must succeed before accepting irreversible packet outputs.
	if wireAvailable && p.pcapWriter != nil {
		accepted, err := p.queueUnifiedPCAPPackets(batch, packets)
		if err != nil {
			return fmt.Errorf("write unified original PCAP: %w", err)
		}
		if !accepted && batch.OfflineProvenanceVersion != 0 {
			return errors.New("prepared packet batch was refused by unified PCAP output")
		}
	}
	if wireAvailable && p.tlsKeylogWriter != nil {
		for _, packet := range packets {
			if packet.TlsKeys != nil {
				p.tlsKeylogWriter.ProcessPacketKeys(packet)
			}
		}
	}

	if nativeInput {
		p.normalizeNativeRADIUS(batch, packets)
		if err := retainNativeEventAnnotations(batch, packets); err != nil {
			logger.Error("Failed to retain native analyzer annotations", "source_id", sourceID, "error", err)
			return fmt.Errorf("retain native analyzer annotations: %w", err)
		}
		p.emitConsumerNativeProtocolEvents(batch)
	} else {
		if err := p.normalizeRADIUSBatch(batch, packets); err != nil {
			logger.Error("Failed to normalize RADIUS capture batch", "source_id", sourceID, "error", err)
			return fmt.Errorf("normalize RADIUS capture batch: %w", err)
		}
		if batch.OfflineProvenanceVersion != 0 {
			if eventAnalysis {
				if err := p.emitPreparedProtocolEvents(batch, packets); err != nil {
					return fmt.Errorf("analyze prepared protocol events: %w", err)
				}
			}
		} else {
			p.emitConsumerProtocolEvents(batch, packets)
		}
	}
	if !packetOutput || !wireAvailable {
		for index := range batch.Envelopes {
			p.advanceCallAnalysisObservation(batch, index)
			p.advanceCallCorrelationObservation(batch, index)
		}
		// Event forwarding and structured logs consume the analysis above. With
		// no packet output, avoid packet-only aggregation and serialization.
		return nil
	}

	// Aggregate VoIP call state from packet metadata
	callPackets := make([]*data.CapturedPacket, len(packets))
	for index, packet := range packets {
		// An ordinary wire Call-ID must not impersonate an internal replay
		// or delivery key. Inspect enriched metadata as well as sender hints.
		callScopes[index] = p.scopeLegacyLiveCallKey(callScopes[index], packet.GetMetadata().GetSip().GetCallId())
		callPackets[index] = scopedCallPacket(packet, callScopes[index])
	}
	voipAllowed := make([]bool, len(packets))
	for index := range voipAllowed {
		envelope := batch.Envelopes[index]
		voipAllowed[index] = !envelope.CallLifecycleRejected && !envelope.CallLifecycleSignalingOnly
	}
	// A rejected SIP observation can have its own current task authorization
	// during terminal ACK grace, after call completion, or during a verified
	// rejected retry. The output path requires independent capture and task
	// authorization and grants no call ownership.
	signalingOnly := make([]bool, len(packets))
	markRejectedCallSignaling := func(index int) bool {
		packet := callPackets[index]
		sip := packet.GetMetadata().GetSip()
		if !p.isLIEnabled() || !batch.MediaSourceTrusted || sip.GetCallId() == "" || packet.GetMetadata().GetRtp() != nil || packet.Radius != nil {
			return false
		}
		if p.callAggregator != nil && !p.callAggregator.CanProcessPacketAnalysis(packet, callScopes[index], callOwners[index]) {
			return false
		}
		envelope := batch.Envelopes[index]
		completed := envelope.CallLifecycleRetired ||
			p.callLifecycle != nil && p.callLifecycle.HasCompletedCall(sip.CallId) ||
			p.callAggregator != nil && p.callAggregator.WasFinalized(sip.CallId)
		signalingOnly[index] = completed || envelope.CallLifecycleSignalingOnly
		if !signalingOnly[index] && !envelope.CallLifecycleRejected && p.callAggregator != nil {
			call, found := p.callAggregator.GetCall(sip.CallId)
			signalingOnly[index] = found && (call.AwaitingFailureACK() ||
				p.observeRejectedRetryLISignaling(batch, index, packets[index], callOwners[index]))
		}
		return signalingOnly[index]
	}
	// Replay clocks may finalize a call at the next record. Transfer each
	// accepted record to its writer before exposing that later clock value.
	// LI and per-call output share one record-scoped admission. Deferred replay
	// snapshots acquire separate exact-generation custody for their callbacks.
	earlyCallWrites := make([]bool, len(packets))
	earlyLIHandled := make([]bool, len(packets))
	writeReplayCallPacket := func(index int) error {
		if callOwners[index] == "" || callOwners[index] == voip.NativeLiveCallClockOwner {
			return nil
		}
		if !voipAllowed[index] {
			if signalingOnly[index] {
				earlyLIHandled[index] = true
				p.processBatchLISignalingPacket(batch, index, packets[index])
			}
			return nil
		}
		packet := callPackets[index]
		var admission *CallAdmission
		if p.isLIEnabled() && p.callLifecycle != nil && packet.Metadata != nil && packet.Metadata.Sip != nil && packet.Metadata.Sip.CallId != "" && len(packet.Data) > 0 {
			var err error
			admission, err = p.callLifecycle.Admit(packet.Metadata.Sip.CallId)
			if err != nil {
				voipAllowed[index] = false
				logger.Debug("Replay packet call admission rejected", "call_id", packet.Metadata.Sip.CallId, "error", err)
				if IsCallFinalized(err) && markRejectedCallSignaling(index) {
					earlyLIHandled[index] = true
					p.processBatchLISignalingPacket(batch, index, packets[index])
					return nil
				}
				if capture != nil {
					return fmt.Errorf("prepared call packet %d admission: %w", index, err)
				}
				return nil
			}
		}
		defer admission.Release()
		if p.isLIEnabled() {
			earlyLIHandled[index] = true
			p.processBatchLIPacket(batch, index, packets[index], admission)
		}
		if p.sessionOutputManager != nil && packet.Metadata != nil && packet.Metadata.Sip != nil && packet.Metadata.Sip.CallId != "" && len(packet.Data) != 0 {
			earlyCallWrites[index] = true
			if err := p.writeConsumerSessionPacket(batch, index, packet, admission); err != nil {
				if capture != nil {
					return fmt.Errorf("write prepared call packet %d: %w", index, err)
				}
				if nativePCAPOriginals(batch, index) != nil && !errors.Is(err, errSessionOutputClosed) && !IsCallFinalized(err) {
					return fmt.Errorf("write original records for call packet %d: %w", index, err)
				}
				if batch.DeferredConsumerAdmission != nil && !errors.Is(err, errSessionOutputClosed) && !IsCallFinalized(err) {
					return fmt.Errorf("write raw custody call packet %d: %w", index, err)
				}
				if !errors.Is(err, errSessionOutputClosed) && !IsCallFinalized(err) {
					logger.Warn("Failed to write packet to call PCAP", "call_id", packets[index].Metadata.Sip.CallId, "error", err)
				}
			}
		}
		// Replay snapshots retain their own exact-generation admission until the
		// callback finishes. Release this record's LI/PCAP admission before
		// accepting the next record, which may supply required response evidence.
		return nil
	}
	for index, packet := range callPackets {
		p.advanceCallAnalysisObservation(batch, index)
		if !voipAllowed[index] {
			if !markRejectedCallSignaling(index) && capture != nil {
				return fmt.Errorf("prepared call packet %d lifecycle admission rejected", index)
			}
			if err := writeReplayCallPacket(index); err != nil {
				return err
			}
			continue
		}
		if p.callAggregator != nil && packet.Metadata != nil && (packet.Metadata.Sip != nil || packet.Metadata.Rtp != nil) {
			var claim *packetdedup.Claim
			if packet.Metadata.Sip != nil && packet.Metadata.Sip.CallId != "" {
				var include bool
				claim, include = p.beginPacketConsumer(batch, index, "analysis/calls/"+packet.Metadata.Sip.CallId)
				if !include {
					voipAllowed[index] = p.duplicateCallPacketAllowed(packet)
					if !voipAllowed[index] && !markRejectedCallSignaling(index) && capture != nil {
						return fmt.Errorf("prepared call packet %d duplicate lifecycle admission rejected", index)
					}
					if err := writeReplayCallPacket(index); err != nil {
						return err
					}
					continue
				}
			}
			if p.sessionOutputManager != nil {
				if monitor, ok := p.sessionOutputManager.monitor.(*CallCompletionMonitor); ok {
					voipAllowed[index] = monitor.ProcessPacketAnalysis(packet, sourceID, callScopes[index], callOwners[index])
				} else {
					voipAllowed[index] = p.callAggregator.ProcessPacketAnalysis(packet, sourceID, callScopes[index], callOwners[index])
				}
			} else {
				voipAllowed[index] = p.callAggregator.ProcessPacketAnalysis(packet, sourceID, callScopes[index], callOwners[index])
			}
			finishPacketConsumer(claim, voipAllowed[index])
			if !voipAllowed[index] && !markRejectedCallSignaling(index) && capture != nil {
				return fmt.Errorf("prepared call packet %d analysis rejected", index)
			}
		}
		if err := writeReplayCallPacket(index); err != nil {
			return err
		}
	}

	// Correlate SIP calls across B2BUA boundaries
	if p.callCorrelator != nil {
		for index, packet := range callPackets {
			p.advanceCallCorrelationObservation(batch, index)
			if !voipAllowed[index] {
				continue
			}
			if canProjectCallCorrelation(packet.GetMetadata().GetSip()) {
				claim, include := p.beginPacketConsumer(batch, index, "analysis/correlation")
				if !include {
					continue
				}
				accepted := p.callCorrelator.processAcceptedPacketAnalysis(packet, sourceID, callScopes[index], callOwners[index], p.callAggregator)
				finishPacketConsumer(claim, accepted)
				if capture != nil && !accepted {
					return fmt.Errorf("prepared call packet %d correlation rejected", index)
				}
			}
		}
	}

	// Process LI (Lawful Interception) if enabled
	// This is a no-op if built without -tags li or if LI is not enabled
	packetAdmissions := make([]*CallAdmission, len(packets))
	defer func() {
		for _, admission := range packetAdmissions {
			admission.Release()
		}
	}()
	if p.isLIEnabled() && p.sessionOutputManager != nil && p.sessionOutputManager.writer != nil && p.callLifecycle != nil {
		for index, packet := range packets {
			if !voipAllowed[index] || earlyLIHandled[index] {
				continue
			}
			if packet.Metadata == nil || packet.Metadata.Sip == nil || packet.Metadata.Sip.CallId == "" || len(packet.Data) == 0 {
				continue
			}
			admission, admissionErr := p.callLifecycle.Admit(callPackets[index].Metadata.Sip.CallId)
			if admissionErr == nil {
				packetAdmissions[index] = admission
			}
			if IsCallFinalized(admissionErr) && markRejectedCallSignaling(index) {
				voipAllowed[index] = false
				continue
			}
			if capture != nil && admissionErr != nil {
				return fmt.Errorf("prepared call packet %d admission: %w", index, admissionErr)
			}
		}
	}
	if p.isLIEnabled() {
		for index, pkt := range packets {
			if earlyLIHandled[index] {
				continue
			}
			if voipAllowed[index] {
				p.processBatchLIPacket(batch, index, pkt, packetAdmissions[index])
			} else if signalingOnly[index] {
				p.processBatchLISignalingPacket(batch, index, pkt)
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
					if capture != nil && writeErr != nil {
						return fmt.Errorf("write prepared call packet %d: %w", index, writeErr)
					}
					if nativePCAPOriginals(batch, index) != nil && writeErr != nil && !errors.Is(writeErr, errSessionOutputClosed) && !IsCallFinalized(writeErr) {
						return fmt.Errorf("write original records for call packet %d: %w", index, writeErr)
					}
					if batch.DeferredConsumerAdmission != nil && writeErr != nil && !errors.Is(writeErr, errSessionOutputClosed) && !IsCallFinalized(writeErr) {
						return fmt.Errorf("write raw custody call packet %d: %w", index, writeErr)
					}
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
				writeErr := p.writeConsumerRotatingPacket(batch, index, packet)
				if writeErr != nil {
					if capture != nil {
						return fmt.Errorf("write prepared rotating PCAP packet %d: %w", index, writeErr)
					}
					if nativePCAPOriginals(batch, index) != nil {
						return fmt.Errorf("write original records for rotating PCAP packet %d: %w", index, writeErr)
					}
					logger.Warn("Failed to write packet to auto-rotate PCAP", "error", writeErr)
				}
			}
		}
	}

	forwardPackets := p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents()
	// An event upstream may have fallen back to packet forwarding since
	// preflight. Recheck at the output boundary before handing it any file batch.
	if forwardPackets && batch.OfflineProvenanceVersion != 0 {
		return packetwire.ErrOfflineProvenanceUnsupported
	}
	if forwardPackets && batch.HasLiveTransportFragments() {
		return packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	if forwardPackets && batch.HasLiveTransportTCPOriginals() {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	monitorPackets := p.hasPacketSubscribers()
	if forwardPackets || monitorPackets {
		if err := refreshEnvelopes(batch, packets); err != nil {
			logger.Error("Failed to retain processed packet metadata", "error", err, "source_id", batch.SourceID, "sequence", batch.Sequence)
			return fmt.Errorf("retain processed packet metadata: %w", err)
		}
		if batch.HasLiveTransportTCPOriginals() {
			// Observers receive the synthesized SIP packet. Only the terminal
			// PCAP writers consume the separately verified originals.
			protoBatch, err = batch.ToProcessingProtoBatchE()
		} else if batch.HasLiveTransportFragments() {
			protoBatch, err = batch.ToLiveFragmentMonitorBatchE()
		} else if batch.FragmentOriginalsVersion != 0 && hasFragmentOriginals(batch) {
			// A monitor without physical-fragment support must see the
			// unsupported representation at its own final capability check.
			protoBatch, err = batch.ToFragmentTransportProtoBatchE()
		} else if batch.OfflineProvenanceVersion != 0 {
			// Subscriber-specific negotiation is enforced at its final send.
			protoBatch, err = batch.ToOfflineTransportProtoBatchE()
		} else {
			protoBatch, err = batch.ToProtoBatchE()
		}
		if err != nil {
			logger.Error("Failed to encode processed packet batch", "error", err, "source_id", batch.SourceID, "sequence", batch.Sequence)
			return fmt.Errorf("encode processed packet batch: %w", err)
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
			timestamp, err := packetwire.PacketAnalysisTime(pkt)
			if err != nil {
				p.recordVIFInjectionError()
				logger.Warn("Refused virtual interface packet timestamp", "error", err)
				continue
			}
			display := types.PacketDisplay{
				Original:               batch.Envelopes[index].Original,
				Interface:              pkt.InterfaceName,
				ObservationDomain:      pkt.ObservationDomain,
				ObservationDomainKnown: pkt.ObservationDomainKnown,
				Timestamp:              timestamp,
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
					p.recordVIFInjectionError()
					logger.Warn("Failed to inject packet to virtual interface", "error", err)
				}
				continue
			}
			displayPackets = append(displayPackets, display)
		}

		// Inject batch (non-blocking)
		if p.packetDuplicates == nil {
			if err := p.vifManager.InjectPacketBatch(displayPackets); err != nil {
				p.recordVIFInjectionError()
				logger.Warn("Failed to inject packet batch to virtual interface", "error", err)
			}
		}
	}
	return nil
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
	if batch.OfflineProvenanceVersion != 0 {
		return refreshPreparedAnnotations(batch, packets)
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
