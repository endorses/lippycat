package grpcadapter

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// ToPacketBatchWithOfflineTCPOriginals creates an owned wire batch for
// negotiated finite replay. Group payloads remain borrowed through validation.
func ToPacketBatchWithOfflineTCPOriginals(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
	return ToPacketBatchWithOfflineTCPOriginalsForVersion(batch, packetwire.OfflineTCPOriginalsVersion)
}

// ToPacketBatchWithOfflineTCPOriginalsForVersion creates an owned batch for
// the exact finite profile selected before opening the source.
func ToPacketBatchWithOfflineTCPOriginalsForVersion(batch *pipeline.PacketBatch, version uint32) (*data.PacketBatch, error) {
	wire, err := toPacketBatch(batch, func(envelope *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
		if envelope != nil && envelope.FragmentOriginals != nil {
			return nil, packetwire.ErrFragmentOriginalsUnsupported
		}
		packet, err := ToCapturedPacketWithOfflineProvenance(envelope)
		if err != nil {
			return nil, err
		}
		if len(envelope.TCPOriginals) != 0 || len(envelope.TCPOriginalOrdinals) != 0 || len(envelope.OfflineTCPOriginalFragmentCompletions) != 0 {
			packet.OfflineTcpOriginals, err = packetwire.BorrowOfflineTCPOriginalsForVersion(packet, envelope.TCPOriginals, envelope.TCPOriginalOrdinals, envelope.OfflineTCPOriginalFragmentCompletions, version)
			if err != nil {
				return nil, err
			}
		}
		return packet, nil
	})
	if err != nil {
		return nil, err
	}
	if err := VerifyPacketBatchWithOfflineTCPOriginalsForVersion(wire, version); err != nil {
		return nil, err
	}
	for _, packet := range wire.GetPackets() {
		for _, record := range packet.GetOfflineTcpOriginals().GetRecords() {
			record.Data = bytes.Clone(record.Data)
		}
	}
	return wire, nil
}

// VerifyPacketBatchWithOfflineTCPOriginals checks the negotiated finite
// replay representation without copying its records or building envelopes.
// A transit relay can forward the validated wire batch under its existing owner.
func VerifyPacketBatchWithOfflineTCPOriginals(wire *data.PacketBatch) error {
	return VerifyPacketBatchWithOfflineTCPOriginalsForVersion(wire, packetwire.OfflineTCPOriginalsVersion)
}

// VerifyPacketBatchWithOfflineTCPOriginalsForVersion checks the exact finite
// profile and independently reconstructs its selected SIP messages.
func VerifyPacketBatchWithOfflineTCPOriginalsForVersion(wire *data.PacketBatch, version uint32) error {
	if err := packetwire.ValidateBatchWithOfflineTCPOriginalsForVersion(wire, packetwire.OriginalPacketViewProfile, version); err != nil {
		return err
	}
	for i, packet := range wire.GetPackets() {
		if _, err := verifiedOfflineTCPPacket(packet, version); err != nil {
			return fmt.Errorf("verify finite TCP SIP packet %d: %w", i, err)
		}
	}
	return nil
}

// FromPacketBatchWithOfflineTCPOriginals verifies TCP coverage and SIP
// attribution before creating immutable physical records for local PCAP sinks.
func FromPacketBatchWithOfflineTCPOriginals(batch *data.PacketBatch) (*pipeline.PacketBatch, error) {
	return FromPacketBatchWithOfflineTCPOriginalsForVersion(batch, packetwire.OfflineTCPOriginalsVersion)
}

// FromPacketBatchWithOfflineTCPOriginalsForVersion admits verified physical
// records for the exact finite profile and creates the logical analysis view.
func FromPacketBatchWithOfflineTCPOriginalsForVersion(batch *data.PacketBatch, version uint32) (*pipeline.PacketBatch, error) {
	if err := packetwire.ValidateBatchWithOfflineTCPOriginalsForVersion(batch, packetwire.OriginalPacketViewProfile, version); err != nil {
		return nil, err
	}
	return fromPacketBatch(batch, func(packet *data.CapturedPacket, source pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
		verified, err := verifiedOfflineTCPPacket(packet, version)
		if err != nil {
			return nil, err
		}
		var metadata func(*pipeline.PacketEnvelope, *data.PacketMetadata) error
		if verified.sipVerified {
			metadata = verifiedSIPMetadata(verified.event)
		}
		envelope, err := fromCapturedFilePacketWithMetadata(packet, source, verified.value, metadata)
		if err != nil {
			return nil, err
		}
		if len(verified.records) == 0 {
			return envelope, nil
		}
		facts := envelope.Source.ObservationScope.Facts()
		facts.Layers, facts.EncapsulationKnown = verified.path.Encapsulation()
		facts.IPVersion = verified.path.IPVersion()
		scope, err := observationscope.New(facts)
		if err != nil {
			envelope.ReleasePreparedMetadata()
			return nil, fmt.Errorf("verified physical TCP SIP path: %w", err)
		}
		envelope.Source.ObservationScope = scope
		if err := attachVerifiedTCPOriginals(envelope, verified.records, verified.value.Packet.OriginalLinkType); err != nil {
			return nil, err
		}
		return envelope, nil
	})
}

func attachVerifiedTCPOriginals(envelope *pipeline.PacketEnvelope, records []packetview.TCPOriginalRecord, link layers.LinkType) error {
	envelope.TCPOriginals = make([]*packetview.OriginalRecord, 0, len(records))
	envelope.TCPOriginalOrdinals = make([]uint64, 0, len(records))
	for i, record := range records {
		original, err := packetview.NewOriginalRecord(record.Data, link, record.Capture, packetview.Recipe{Version: packetview.Version})
		if err != nil {
			envelope.ReleasePreparedMetadata()
			return err
		}
		envelope.TCPOriginals = append(envelope.TCPOriginals, original)
		envelope.TCPOriginalOrdinals = append(envelope.TCPOriginalOrdinals, record.PhysicalOrdinal)
		if record.FragmentCompletion.Known {
			if envelope.OfflineTCPOriginalFragmentCompletions == nil {
				envelope.OfflineTCPOriginalFragmentCompletions = make([]packetview.TCPFragmentCompletion, len(records))
			}
			envelope.OfflineTCPOriginalFragmentCompletions[i] = record.FragmentCompletion
		}
	}
	return nil
}

type verifiedOfflineTCP struct {
	value       packetwire.OfflineProvenance
	records     []packetview.TCPOriginalRecord
	path        observationscope.Scope
	event       sip.Event
	sipVerified bool
}

func verifiedOfflineTCPPacket(packet *data.CapturedPacket, version uint32) (verifiedOfflineTCP, error) {
	value, records, err := packetwire.OfflineTCPPacketForVersion(packet, version)
	if err != nil || value.Representation != packetwire.OfflineDerivedRepresentative {
		return verifiedOfflineTCP{value: value}, err
	}
	// The selected stream still supports ordinary offline products, including
	// derived UDP from the native IP reassembler. Only a group or the TCP SIP
	// synthesis needs the exact message check.
	if len(records) == 0 {
		view := packetview.DecodeOuter(packet.Data, value.Packet.EffectiveLinkType)
		_, tcp := view.Packet.TransportLayer().(*layers.TCP)
		if !tcp || packet.GetMetadata().GetSip() == nil {
			return verifiedOfflineTCP{value: value}, nil
		}
	}
	verify := capture.VerifyOfflineTCPSIPOriginals
	if version == packetwire.DirectOfflineTCPOriginalsVersion {
		verify = capture.VerifyOfflineFragmentedTCPSIPOriginals
	}
	event, path, err := verify(records, packet.Data, value.Packet)
	if err != nil {
		return verifiedOfflineTCP{}, err
	}
	if err := validateReplaySIPAttribution(packet.Metadata, event); err != nil {
		return verifiedOfflineTCP{}, err
	}
	return verifiedOfflineTCP{value: value, records: records, path: path, event: event, sipVerified: true}, nil
}

// verifiedSIPMetadata fills the analysis tuple from a verified TCP message.
// The original signed transport annotations remain untouched.
func verifiedSIPMetadata(event sip.Event) func(*pipeline.PacketEnvelope, *data.PacketMetadata) error {
	return func(envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
		canonical := proto.CloneOf(metadata)
		canonical.Protocol, canonical.Transport = "SIP", "TCP"
		canonical.SrcIp, canonical.DstIp = event.SourceIP, event.DestinationIP
		canonical.SrcPort, canonical.DstPort = uint32(event.SourcePort), uint32(event.DestinationPort)
		var err error
		envelope.Metadata, err = prepareMetadata(canonical)
		return err
	}
}

func validateReplaySIPAttribution(metadata *data.PacketMetadata, event sip.Event) error {
	claim := metadata.GetSip()
	if claim == nil || metadata.Rtp != nil || metadata.Email != nil || metadata.Dns != nil || metadata.Tls != nil || metadata.Http != nil ||
		metadata.Protocol != "" && metadata.Protocol != "SIP" || metadata.Transport != "" && metadata.Transport != "TCP" ||
		!optionalSIPAddressMatches(metadata.SrcIp, event.SourceIP) || !optionalSIPAddressMatches(metadata.DstIp, event.DestinationIP) ||
		metadata.SrcPort != 0 && metadata.SrcPort != uint32(event.SourcePort) ||
		metadata.DstPort != 0 && metadata.DstPort != uint32(event.DestinationPort) {
		return errors.New("derived TCP SIP packet metadata differs from its protocol or direction")
	}
	if claim.CallId != event.CallID || claim.Method != event.Method || claim.ResponseCode != uint32(event.ResponseCode) ||
		claim.CseqMethod != event.CSeqMethod || claim.CseqNumber != event.CSeqNumber || claim.ViaBranch != event.ViaBranch ||
		claim.FromTag != event.FromTag || claim.ToTag != event.ToTag || claim.FromUri != event.FromURI || claim.ToUri != event.ToURI ||
		claim.FromUser != event.FromUser || claim.ToUser != event.ToUser || claim.PAssertedIdentity != event.PAssertedIdentity ||
		!slices.Equal(claim.MediaPorts, sip.MediaPorts(event.SDP)) {
		return errors.New("derived TCP SIP attribution differs from its selected message")
	}
	return nil
}

func optionalSIPAddressMatches(claim, verified string) bool {
	if claim == "" {
		return true
	}
	a, err := netip.ParseAddr(claim)
	b, verifiedErr := netip.ParseAddr(verified)
	return err == nil && verifiedErr == nil && a.Unmap() == b.Unmap()
}
