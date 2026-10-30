package pcap

import (
	"fmt"
	"math"
	"time"

	"github.com/google/gopacket"
)

// ValidateCaptureInfo rejects records that cannot be represented faithfully by
// the PCAP header. It never truncates packet data or rewrites original lengths.
func ValidateCaptureInfo(ci gopacket.CaptureInfo, data []byte, snaplen uint32) error {
	if ci.CaptureLength < 0 || ci.Length < 0 || uint64(ci.CaptureLength) > math.MaxUint32 || uint64(ci.Length) > math.MaxUint32 {
		return fmt.Errorf("PCAP packet lengths must fit unsigned 32-bit fields")
	}
	if ci.CaptureLength != len(data) {
		return fmt.Errorf("PCAP capture length %d differs from data length %d", ci.CaptureLength, len(data))
	}
	if ci.CaptureLength > ci.Length {
		return fmt.Errorf("PCAP capture length %d exceeds original length %d", ci.CaptureLength, ci.Length)
	}
	if uint64(ci.CaptureLength) > uint64(snaplen) {
		return fmt.Errorf("PCAP capture length %d exceeds file snaplen %d", ci.CaptureLength, snaplen)
	}
	if seconds := ci.Timestamp.Unix(); seconds < 0 || seconds > math.MaxUint32 {
		return fmt.Errorf("PCAP timestamp seconds must fit an unsigned 32-bit field")
	}
	return nil
}

// ResolveCaptureInfo preserves supplied capture metadata. Legacy callers that
// provide bytes alone retain their existing complete-record interpretation.
func ResolveCaptureInfo(timestamp time.Time, data []byte, snaplen uint32, metadata ...gopacket.CaptureInfo) (gopacket.CaptureInfo, error) {
	if len(metadata) > 1 {
		return gopacket.CaptureInfo{}, fmt.Errorf("PCAP packet accepts at most one capture metadata record")
	}
	ci := gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(data), Length: len(data)}
	if len(metadata) == 1 {
		ci = metadata[0]
	}
	if err := ValidateCaptureInfo(ci, data, snaplen); err != nil {
		return gopacket.CaptureInfo{}, err
	}
	return ci, nil
}
