package capture

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	pcaputil "github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// OfflineTCPFragmentRecordEligible allows a finite producer to use its
// logical SIP synthesis when a borrowed physical fragment is ineligible.
func OfflineTCPFragmentRecordEligible(raw []byte, link layers.LinkType, ci gopacket.CaptureInfo, context offline.CaptureContext) bool {
	return link == layers.LinkTypeEthernet && context.LinkType == uint32(layers.LinkTypeEthernet) &&
		!ci.Timestamp.IsZero() && ci.CaptureLength == len(raw) && ci.Length == ci.CaptureLength &&
		uint64(ci.InterfaceIndex) == uint64(context.InterfaceID) && validFragmentCaptureInfo(ci, true, context) &&
		physicalTCPFragmentFraming(raw)
}

// LiveTCPFragmentRecordEligible checks whether a physical live TCP fragment
// can be represented exactly in the v2 profile and a classic PCAP sink.
func LiveTCPFragmentRecordEligible(raw []byte, link layers.LinkType, ci gopacket.CaptureInfo) bool {
	return link == layers.LinkTypeEthernet && !ci.Timestamp.IsZero() && uint64(ci.InterfaceIndex) <= math.MaxUint32 && ci.Length == ci.CaptureLength &&
		pcaputil.ValidateCaptureInfo(ci, raw, constants.DefaultPCAPSnapLen) == nil && physicalTCPFragmentFraming(raw)
}

// VerifyOfflineFragmentedTCPSIPOriginals proves one selected SIP message from
// native TCP segments and optionally reassembled groups of physical fragments.
// The retained result uses the original file order and capture metadata.
func VerifyOfflineFragmentedTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, provenance offline.PacketProvenance) (sip.Event, observationscope.Scope, error) {
	event, scope, _, err := verifiedOfflineFragmentedTCPSIPOriginals(records, logical, provenance)
	return event, scope, err
}

func verifiedOfflineFragmentedTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, provenance offline.PacketProvenance) (sip.Event, observationscope.Scope, []packetview.TCPOriginalRecord, error) {
	var noScope observationscope.Scope
	if len(records) > constants.MaxIPFragmentRecords || len(records) != 0 &&
		(provenance.OriginalLinkType != layers.LinkTypeEthernet || provenance.EffectiveLinkType != layers.LinkTypeEthernet) {
		return sip.Event{}, noScope, nil, errors.New("invalid finite TCP SIP record count or link type")
	}
	segments, err := projectFragmentedTCPOriginals(records, func(record packetview.TCPOriginalRecord) bool {
		return OfflineTCPFragmentRecordEligible(record.Data, layers.LinkTypeEthernet, record.Capture, provenance.Context)
	})
	if err != nil {
		return sip.Event{}, noScope, nil, err
	}
	event, scope, err := verifyOfflineTCPSIPOriginals(records, segments, logical, provenance)
	return event, scope, segments, err
}

// VerifyLiveFragmentedTCPSIPOriginals proves one selected SIP message from
// live native segments and optionally reassembled groups of Ethernet fragments.
func VerifyLiveFragmentedTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, capturedAt time.Time, completionOrdinal uint64) (sip.Event, observationscope.Scope, error) {
	event, scope, _, err := verifiedLiveFragmentedTCPSIPOriginals(records, logical, capturedAt, completionOrdinal)
	return event, scope, err
}

func verifiedLiveFragmentedTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, capturedAt time.Time, completionOrdinal uint64) (sip.Event, observationscope.Scope, []packetview.TCPOriginalRecord, error) {
	if len(records) > constants.MaxIPFragmentRecords {
		return sip.Event{}, observationscope.Scope{}, nil, errors.New("invalid direct live TCP SIP record count")
	}
	segments, err := projectFragmentedTCPOriginals(records, func(record packetview.TCPOriginalRecord) bool {
		return LiveTCPFragmentRecordEligible(record.Data, layers.LinkTypeEthernet, record.Capture)
	})
	if err != nil {
		return sip.Event{}, observationscope.Scope{}, nil, err
	}
	event, scope, err := verifyLiveTCPSIPOriginals(records, segments, logical, capturedAt, completionOrdinal)
	return event, scope, segments, err
}

// projectFragmentedTCPOriginals replaces each exact group only in the verification
// view. Its completing fragment remains the segment's physical observation.
func projectFragmentedTCPOriginals(records []packetview.TCPOriginalRecord, eligible func(packetview.TCPOriginalRecord) bool) ([]packetview.TCPOriginalRecord, error) {
	segments := make([]packetview.TCPOriginalRecord, 0, len(records))
	pending := make(map[uint64]borrowedTCPFragments)
	for i, record := range records {
		if i > 0 && records[i-1].PhysicalOrdinal >= record.PhysicalOrdinal {
			return nil, errors.New("TCP SIP records change physical order")
		}
		completion := record.FragmentCompletion
		if !completion.Known {
			segments = append(segments, record)
			continue
		}
		if completion.Ordinal < record.PhysicalOrdinal {
			return nil, errors.New("TCP SIP fragment follows its claimed completion")
		}
		members := append(pending[completion.Ordinal], record)
		if record.PhysicalOrdinal < completion.Ordinal {
			pending[completion.Ordinal] = members
			continue
		}
		rebuilt, err := reconstructTCPFragmentGroup(members, eligible)
		if err != nil {
			return nil, fmt.Errorf("TCP SIP fragment completion %d: %w", completion.Ordinal, err)
		}
		delete(pending, completion.Ordinal)
		record.Data = rebuilt.Data()
		segments = append(segments, record)
	}
	if len(pending) != 0 {
		return nil, errors.New("TCP SIP fragment group has no completing record")
	}
	return segments, nil
}

type borrowedTCPFragments []packetview.TCPOriginalRecord

func (g borrowedTCPFragments) Len() int { return len(g) }

func (g borrowedTCPFragments) Record(i int) ([]byte, layers.LinkType, gopacket.CaptureInfo, uint64, bool) {
	member := g[i]
	return member.Data, layers.LinkTypeEthernet, member.Capture, member.PhysicalOrdinal, true
}

func reconstructTCPFragmentGroup(group borrowedTCPFragments, eligible func(packetview.TCPOriginalRecord) bool) (gopacket.Packet, error) {
	remaining := maxFragmentOriginalBytes - len(group)*packetview.FragmentDirectoryEntryBytes
	for i, record := range group {
		if len(record.Data) > remaining || !eligible(record) {
			return nil, fmt.Errorf("invalid physical TCP SIP fragment %d", i)
		}
		remaining -= len(record.Data)
	}
	return reconstructPhysicalFragments(group, nil)
}

func physicalTCPFragmentFraming(raw []byte) bool {
	frame := packetview.DecodeOuter(raw, layers.LinkTypeEthernet).Packet
	prefix, ok := outerIPPrefix(frame, layers.LinkTypeEthernet)
	if !ok || frame.ErrorLayer() != nil || frame.Metadata().Truncated {
		return false
	}
	var extent int
	switch ip := frame.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Protocol != layers.IPProtocolTCP || !isIPv4Fragment(ip) || ip.Contents[2] == 0 && ip.Contents[3] == 0 {
			return false
		}
		extent = len(prefix) + int(ip.Length)
	case *layers.IPv6:
		frag := outerIPv6FragmentLayer(frame)
		if ip.NextHeader != layers.IPProtocolIPv6Fragment || frag == nil || frag.NextHeader != layers.IPProtocolTCP || ip.Length == 0 {
			return false
		}
		extent = len(prefix) + len(ip.Contents) + int(ip.Length)
	default:
		return false
	}
	return extent == len(raw) || extent < len(raw) && len(raw) <= 60
}
