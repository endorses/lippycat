//go:build processor || tap || all

package processor

import (
	"errors"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// applyObservationTimes runs only on the custody consumer. Its legacy watermark
// registry remains bounded by permanent transport sessions, never file paths,
// file epochs, interfaces or sections. File high-water availability is supplied
// explicitly and cannot be inferred from legacy nanosecond placeholders.
func (runtime *packetCustody) applyObservationTimes(identity *data.RawPacketIdentity, raw *data.PacketBatch, batch *source.PacketBatch, current bool) error {
	if packetreceipt.ValidIdentity(identity) != nil || raw == nil || batch == nil || len(raw.Packets) != len(batch.Envelopes) {
		return errors.New("invalid custody observation batch")
	}
	if raw.HunterId != identity.SourceId || raw.ProducerSessionId != identity.ProducerSessionId || raw.CaptureEpoch != identity.CaptureEpoch || batch.SourceID != identity.SourceId || batch.ProducerSessionID != identity.ProducerSessionId || batch.CaptureEpoch != identity.CaptureEpoch || raw.Sequence == 0 || raw.Sequence != batch.Sequence {
		return errors.New("custody observation transport identity mismatch")
	}
	switch {
	case packetwire.HasLiveTCPOriginals(raw):
		if current || !batch.HasLiveTransportTCPOriginals() || batch.OfflineProvenanceVersion != 0 || batch.FragmentOriginalsVersion != 0 {
			return errors.New("custody live TCP SIP original observations must remain historical")
		}
		version, err := packetwire.LiveTCPOriginalsBatchVersion(raw)
		if err != nil {
			return err
		}
		if err := packetwire.ValidateDurablePacketBatchWithOriginals(raw, 0, 0, 0, 0, version); err != nil {
			return err
		}
	case packetwire.HasOfflineTCPOriginals(raw):
		if current || batch.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion {
			return errors.New("custody TCP SIP originals must remain historical")
		}
		// Pending decode already checked the store profile and verified the
		// reconstruction. Recheck the headers before advancing any clocks.
		version, err := packetwire.OfflineTCPOriginalsBatchVersion(raw)
		if err != nil {
			return err
		}
		if err := packetwire.ValidateDurablePacketBatchHeadersWithTCPOriginals(raw, batch.OfflineProvenanceVersion, batch.FragmentOriginalsVersion, 0, version); err != nil {
			return err
		}
	case packetwire.HasLiveFragmentOriginals(raw):
		if current || !batch.HasLiveTransportFragments() || batch.OfflineProvenanceVersion != 0 {
			return errors.New("custody live fragment observations must remain historical")
		}
		if err := packetwire.ValidateBatchWithLiveFragmentOriginals(raw, packetwire.OriginalPacketViewProfile); err != nil {
			return err
		}
	case hasOfflinePacketFacts(raw):
		if err := packetwire.ValidateDurableOfflineBatchHeaders(raw, packetwire.OfflineProvenanceVersion, batch.FragmentOriginalsVersion); err != nil {
			return err
		}
	default:
		if err := packetwire.RejectOfflineProvenanceBatch(raw); err != nil {
			return err
		}
	}
	// Check the entire input before changing clocks, late counters or historical
	// state; a malformed suffix must not partially advance accepted-prefix state.
	for index, packet := range raw.Packets {
		envelope := batch.Envelopes[index]
		if packet == nil || envelope == nil {
			return errors.New("nil custody observation packet")
		}
		if (packet.OfflineFragmentOriginals != nil || packet.LiveFragmentOriginals != nil) != (envelope.FragmentOriginals != nil) {
			return errors.New("custody envelope differs from physical fragment ownership")
		}
		liveTCP := packet.LiveTcpOriginals
		if len(packet.GetOfflineTcpOriginals().GetRecords())+len(liveTCP.GetRecords()) != len(envelope.TCPOriginals) ||
			(liveTCP != nil) != (envelope.LiveTCPProvenance != nil) {
			return errors.New("custody envelope differs from physical TCP SIP original ownership")
		}
		if packet.OfflineProvenance != nil {
			var value packetwire.OfflineProvenance
			var err error
			if envelope.FragmentOriginals != nil || len(envelope.TCPOriginals) != 0 {
				// The batch header just checked agreement with these facts.
				// The custody decoder already verified the physical group.
				value, err = packetwire.OfflineProvenanceFromProto(packet.OfflineProvenance)
			} else {
				value, err = packetwire.ValidateOfflinePacketProvenance(packet)
			}
			if err != nil {
				return err
			}
			if envelope.Source.PacketProvenance == nil || !envelope.CaptureTime.Equal(value.Packet.EffectiveCapture.Timestamp) || envelope.Source.ObservationTimeKnown != value.ObservationTimeKnown || !envelope.Source.ObservationTime.Equal(value.ObservationTime) {
				return errors.New("custody envelope differs from exact offline clock")
			}
		} else if packet.LiveFragmentOriginals != nil {
			group := envelope.FragmentOriginals
			if envelope.Source.PacketProvenance != nil || group.Len() != len(packet.LiveFragmentOriginals.Records) {
				return errors.New("custody envelope differs from verified live fragment group")
			}
			_, _, completion, _, _ := group.Record(group.Len() - 1)
			if !envelope.CaptureTime.Equal(completion.Timestamp) {
				return errors.New("custody envelope differs from completing live fragment timestamp")
			}
		} else if liveTCP != nil {
			if err := validateCustodyLiveTCPObservation(liveTCP, envelope); err != nil {
				return err
			}
		} else {
			if err := packetwire.RejectOfflineProvenancePacket(packet); err != nil {
				return err
			}
			if envelope.Source.PacketProvenance != nil {
				return errors.New("custody envelope has unvalidated file provenance")
			}
		}
	}
	batch.HistoricalReplay = batch.HistoricalReplay || !current
	key := identity.SourceId + "\x00" + identity.ProducerSessionId + "\x00" + identity.CaptureEpoch
	watermark, seen := runtime.watermarks[key]
	transportTimeSeen := false
	var late uint64
	for index, packet := range raw.Packets {
		envelope := batch.Envelopes[index]
		if packet.OfflineProvenance != nil {
			batch.HistoricalReplay = true
			if envelope.Source.ObservationTimeKnown && envelope.CaptureTime.Before(envelope.Source.ObservationTime) {
				late++
			}
			continue
		}
		at := time.Unix(0, packet.TimestampNs)
		switch {
		case packet.LiveTcpOriginals != nil:
			at = envelope.CaptureTime
		case packet.LiveFragmentOriginals != nil:
			group := envelope.FragmentOriginals
			_, _, completion, _, known := group.Record(group.Len() - 1)
			if !known {
				// The layout's zero compatibility timestamp cannot advance the
				// durable timeline for an unavailable physical capture time.
				continue
			}
			at = completion.Timestamp
		}
		if seen && at.Before(watermark) {
			late++
		}
		if !seen || at.After(watermark) {
			watermark, seen = at, true
		}
		envelope.Source.ObservationTime = watermark
		envelope.Source.ObservationTimeKnown = true
		transportTimeSeen = true
	}
	if late != 0 {
		runtime.record(&runtime.late, late)
	}
	if transportTimeSeen {
		if runtime.watermarks == nil {
			runtime.watermarks = make(map[string]time.Time)
		}
		runtime.watermarks[key] = watermark
	}
	return nil
}

func validateCustodyLiveTCPObservation(group *data.LiveTCPOriginals, envelope *pipeline.PacketEnvelope) error {
	provenance := envelope.LiveTCPProvenance
	scope := envelope.Source.ObservationScope
	handle, known := scope.LiveHandleIndex()
	if envelope.Source.PacketProvenance != nil || len(envelope.TCPOriginalOrdinals) != len(group.Records) ||
		provenance.CaptureEpoch != group.CaptureEpoch || provenance.PolicyGeneration != group.PolicyGeneration ||
		provenance.HandleIndex != group.HandleIndex || provenance.CompletionOrdinal != group.CompletionOrdinal ||
		scope.CaptureEpoch() != group.CaptureEpoch || !known || handle != group.HandleIndex {
		return errors.New("custody envelope differs from verified live TCP SIP scope")
	}
	// Raw shape validation guarantees one completing ordinal and its exact
	// timestamp. Compare against both the verified physical and logical times.
	for i, record := range group.Records {
		if envelope.TCPOriginals[i] == nil || envelope.TCPOriginalOrdinals[i] != record.PhysicalOrdinal {
			return errors.New("custody envelope differs from verified live TCP SIP record order")
		}
		if record.PhysicalOrdinal == group.CompletionOrdinal {
			stamp := record.Capture.Timestamp
			at := time.Unix(stamp.Seconds, int64(stamp.Nanoseconds))
			if !envelope.CaptureTime.Equal(at) || !envelope.TCPOriginals[i].CaptureInfo().Timestamp.Equal(at) {
				return errors.New("custody envelope differs from completing live TCP SIP timestamp")
			}
		}
	}
	return nil
}
