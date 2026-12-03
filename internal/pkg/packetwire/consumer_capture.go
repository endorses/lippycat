package packetwire

import (
	"errors"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/google/gopacket"
)

// PacketAnalysisTime projects a packet's effective time for analysis and display.
// It does not establish the availability of an original physical capture time or
// grant capture authority. Legacy consumers retain their Unix-epoch meaning of 0.
// Projections check closed header facts; profile admission must also validate
// any packet-view recipe against the represented bytes.
func PacketAnalysisTime(packet *data.CapturedPacket) (time.Time, error) {
	if packet == nil {
		return time.Time{}, errors.New("nil packet")
	}
	if packet.OfflineProvenance == nil {
		if err := RejectOfflineProvenancePacket(packet); err != nil {
			return time.Time{}, err
		}
		return time.Unix(0, packet.TimestampNs), nil
	}
	value, err := validateOfflinePacketHeader(packet)
	if err != nil {
		return time.Time{}, err
	}
	return value.Packet.EffectiveCapture.Timestamp, nil
}

// PacketOriginalCaptureTime returns a physical original's capture time for
// authority checks. Synthetic time and representative origins cannot establish
// that fact. Legacy timestamp zero retains its existing Unix-epoch meaning;
// callers separately enforce their signed-format and authorization bounds.
func PacketOriginalCaptureTime(packet *data.CapturedPacket) (time.Time, error) {
	if packet == nil {
		return time.Time{}, errors.New("nil packet")
	}
	if packet.OfflineProvenance == nil {
		if err := RejectOfflineProvenancePacket(packet); err != nil {
			return time.Time{}, err
		}
		return time.Unix(0, packet.TimestampNs), nil
	}
	value, err := validateOfflinePacketHeader(packet)
	if err != nil {
		return time.Time{}, err
	}
	if value.Packet.Context.TimestampMissing {
		return time.Time{}, errors.New("original physical capture timestamp is unavailable")
	}
	if value.Representation != OfflineOriginal {
		return time.Time{}, errors.New("representative packet has no single physical original")
	}
	return value.Packet.OriginalCapture.Timestamp, nil
}

// PacketOutputCaptureInfo describes the represented bytes for a capture sink.
// An untimed original uses only the effective synthetic time; its physical
// lengths and interface remain intact, and the input's missing-time fact remains
// unchanged. Sink-specific timestamp and link-format bounds still apply.
func PacketOutputCaptureInfo(packet *data.CapturedPacket) (gopacket.CaptureInfo, error) {
	if packet == nil {
		return gopacket.CaptureInfo{}, errors.New("nil packet")
	}
	if packet.OfflineProvenance == nil {
		if err := RejectOfflineProvenancePacket(packet); err != nil {
			return gopacket.CaptureInfo{}, err
		}
		return gopacket.CaptureInfo{Timestamp: time.Unix(0, packet.TimestampNs), CaptureLength: int(packet.CaptureLength), Length: int(packet.OriginalLength), InterfaceIndex: int(packet.InterfaceIndex)}, nil
	}
	value, err := validateOfflinePacketHeader(packet)
	if err != nil {
		return gopacket.CaptureInfo{}, err
	}
	if value.Representation == OfflineDerivedRepresentative {
		return value.Packet.EffectiveCapture, nil
	}
	ci := value.Packet.OriginalCapture
	if value.Packet.Context.TimestampMissing {
		ci.Timestamp = value.Packet.EffectiveCapture.Timestamp
	}
	return ci, nil
}

// PacketOutputPCAPInfo also reports whether a PCAP sink must preserve the exact
// link instead of applying its legacy framing fallback. An intact profile-one
// original declares its physical DLT_NULL even though the wire scalar is zero.
func PacketOutputPCAPInfo(packet *data.CapturedPacket) (gopacket.CaptureInfo, bool, error) {
	ci, err := PacketOutputCaptureInfo(packet)
	if err != nil {
		return ci, false, err
	}
	if packet.OfflineProvenance != nil {
		return ci, true, nil
	}
	recipe := packet.PacketViewRecipe
	if packet.LinkType != 0 || recipe == nil || len(recipe.Steps) != 0 {
		return ci, false, nil
	}
	_, err = RecipeFromProto(recipe)
	return ci, err == nil, err
}
