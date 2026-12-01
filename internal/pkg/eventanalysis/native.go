package eventanalysis

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
)

// nativeObservation separates a supplied effective capture time (which may be
// synthetic) from evidence of a physically timed original. Neither is encoded
// through signed Unix nanoseconds before native analysis.
type nativeObservation struct {
	at                      time.Time
	progress                time.Time
	progressKnown           bool
	supplied, physicalKnown bool
	physicalTruncated       bool
	radius                  *radius.Observation
}

func nativeObservationForInfo(info capture.PacketInfo, at time.Time) nativeObservation {
	offline := info.SourcePath != "" || info.Provenance != nil || info.ObservationScope.InputFile() != "" || info.ObservationTimeKnown
	supplied := offline || !at.IsZero()
	physical := supplied
	if info.Provenance != nil && info.Provenance.Context.TimestampMissing {
		physical = false
	}
	var physicalTruncated bool
	if original := info.OriginalRecord(); original != nil {
		captureInfo := original.CaptureInfo()
		physicalTruncated = captureInfo.CaptureLength < captureInfo.Length
	}
	return nativeObservation{at: at, progress: info.ObservationTime, progressKnown: info.ObservationTimeKnown, supplied: supplied, physicalKnown: physical, physicalTruncated: physicalTruncated, radius: info.RADIUS}
}

// ObserveEnvelopes observes verified native capture values without a packet-wire
// timestamp conversion. Legacy remote packets must use ObserveCaptured instead.
func (r *Runtime) ObserveEnvelopes(source Source, envelopes []*pipeline.PacketEnvelope) error {
	_, err := r.observeEnvelopes(source, envelopes, false)
	return err
}

// ObserveEnvelopesAccepted reports per-original analysis admission. Envelopes and
// their immutable payload remain borrowed for the duration of this call.
func (r *Runtime) ObserveEnvelopesAccepted(source Source, envelopes []*pipeline.PacketEnvelope) ([]bool, error) {
	return r.observeEnvelopes(source, envelopes, true)
}
func (r *Runtime) observeEnvelopes(source Source, envelopes []*pipeline.PacketEnvelope, collect bool) ([]bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return nil, fmt.Errorf("event analysis runtime is closed")
	}
	var accepted []bool
	if collect {
		accepted = make([]bool, len(envelopes))
	}
	var firstErr error
	invalid := 0
	for i, envelope := range envelopes {
		if envelope != nil && envelope.Source.Kind == pipeline.SourceLiveCapture && envelope.NativeLiveTCPOriginalsRetired {
			// The physical group lost its source authority. Its logical packet
			// remains available to other consumers, with no event claim here.
			continue
		}
		err := r.observeEnvelope(source, envelope)
		if err != nil {
			r.addOwnedCounter(&r.stats.Invalid, 1)
			invalid++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if collect {
			accepted[i] = true
		}
	}
	if invalid > 0 {
		return accepted, fmt.Errorf("analyze native envelopes: %d of %d invalid: %w", invalid, len(envelopes), firstErr)
	}
	return accepted, nil
}
func (r *Runtime) observeEnvelope(source Source, e *pipeline.PacketEnvelope) error {
	if e == nil {
		return fmt.Errorf("native envelope is required")
	}
	if e.Source.Kind != pipeline.SourceLiveCapture && e.Source.Kind != pipeline.SourcePCAPReplay {
		return fmt.Errorf("native event analysis requires local capture provenance")
	}
	domain := clockdomain.Live
	if e.Source.Kind == pipeline.SourcePCAPReplay {
		domain = clockdomain.Replay
	}
	if domain == clockdomain.Replay {
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	if e.Source.Kind == pipeline.SourcePCAPReplay && len(e.TCPOriginalOrdinals) != 0 {
		return r.observeNativeFileTCPOriginals(source, e)
	}
	if e.Source.Kind == pipeline.SourceLiveCapture && e.NativeLiveTCPProvenance != (packetview.LiveTCPProvenance{}) {
		return r.observeNativeLiveTCPOriginals(source, e)
	}
	raw, err := grpcadapter.NativeCapturedPacketCarrier(e, !r.transportOnlyProfile())
	if err != nil {
		return err
	}
	var packet gopacket.Packet
	if r.transportOnlyProfile() {
		// Dedicated profiles own application admission. Re-decode only transport,
		// rather than forcing a caller's lazy application decoder before reservation.
		packet = gopacket.NewPacket(e.Data, transportOnlyDecoder{e.LinkType}, gopacket.NoCopy)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: e.CaptureTime, CaptureLength: e.CaptureLength, Length: e.OriginalLength, InterfaceIndex: int(e.Source.InterfaceIndex), AncillaryData: e.NativePacketAncillaryData()}
	} else {
		packet = e.Packet()
	}
	if packet == nil {
		return fmt.Errorf("native capture packet is required")
	}
	if source.NodeID == "" {
		source.NodeID = e.Source.NodeID
	}
	if source.ProducerSessionID == "" {
		source.ProducerSessionID = e.Source.ProducerSessionID
	}
	if source.CaptureSource == "" {
		source.CaptureSource = e.Source.NodeID
	}
	if source.CaptureEpoch == "" {
		source.CaptureEpoch = e.Source.CaptureEpoch
	}
	if source.InterfaceName == "" {
		source.InterfaceName = e.Source.InterfaceName
	}
	if source.InputFile == "" {
		source.InputFile = e.Source.InputFile
	}
	if !source.ObservationScope.Available() {
		source.ObservationScope = e.Source.ObservationScope
	}
	if source.InterfaceIndex == 0 {
		source.InterfaceIndex = e.Source.InterfaceIndex
	}
	source, err = sourceWithCheckedEncapsulation(source, e.Source.NativeEncapsulationScope, packet, e.LinkType, e.Original, e.Source.PacketProvenance != nil && e.Source.PacketProvenance.Derived)
	if err != nil {
		return err
	}
	hint := ""
	if raw.Metadata == nil {
		if r.transportOnlyProfile() {
			raw.Metadata = capturedTransportMetadata(packet)
			hint = r.profileProtocolHint()
		} else {
			raw.Metadata, hint = protocolmeta.EnrichForReassembly(packet)
		}
	}
	info := capture.PacketInfo{Packet: packet, Original: e.Original, SourcePath: e.Source.InputFile, Provenance: e.Source.PacketProvenance, ObservationScope: e.Source.ObservationScope, ObservationTime: e.Source.ObservationTime, ObservationTimeKnown: e.Source.ObservationTimeKnown, RADIUS: e.RADIUS}
	native := nativeObservationForInfo(info, e.CaptureTime)
	if e.Original != nil {
		view, viewErr := packetview.Apply(e.Original.Data(), e.Original.LinkType(), e.Original.Recipe())
		if viewErr != nil {
			return viewErr
		}
		if view.Status != packetview.Terminal {
			native.radius = nil
		}
	}
	if e.Source.Kind == pipeline.SourcePCAPReplay {
		native.supplied = true
		native.physicalKnown = e.Source.PacketProvenance == nil || !e.Source.PacketProvenance.Context.TimestampMissing
	}
	observedAt, err := r.observeDecodedCaptured(source, raw, hint, packet, &native, nil)
	if err != nil {
		return err
	}
	r.expireAfterBatch(observedAt)
	return nil
}
