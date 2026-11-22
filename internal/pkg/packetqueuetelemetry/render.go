package packetqueuetelemetry

import (
	"fmt"
	"math"
	"strings"
	"unicode"

	"github.com/endorses/lippycat/api/gen/data"
)

// Lines presents independent owner observations. No population is summed or
// interpreted as loss, heap usage, freshness, health, or flow-control authority.
func Lines(value *data.PacketQueueTelemetry) []string {
	if !Valid(value) {
		return []string{"Packet queue observations: unavailable"}
	}
	lines := []string{"Independent owner snapshots; slots approximate, bytes reserved. Not summed or used as health."}
	if q := value.Capture; q == nil || q.OwnerEpoch == "" || q.RegularLen > q.RegularCapacity || q.SipLen > q.SipCapacity || q.OutputLen > q.OutputCapacity {
		lines = append(lines, "Capture packet queues: unavailable")
	} else {
		lines = append(lines, "Capture queue owner epoch: "+displayEpoch(q.OwnerEpoch),
			fmt.Sprintf("Approximate packet slots len/cap: regular %d/%d; SIP %d/%d; output %d/%d", q.RegularLen, q.RegularCapacity, q.SipLen, q.SipCapacity, q.OutputLen, q.OutputCapacity))
	}
	if q := value.InputPayload; q == nil || q.OwnerEpoch == "" || q.ReservedBytes > q.ByteLimit || q.RegularReservedBytes > q.RegularByteLimit || q.RegularReservedBytes > q.ReservedBytes || q.RegularByteLimit > q.ByteLimit {
		lines = append(lines, "Capture input payload reservation: unavailable")
	} else {
		lines = append(lines, "Input payload owner epoch: "+displayEpoch(q.OwnerEpoch),
			fmt.Sprintf("Input reserved bytes/limit: %d/%d; regular subset %d/%d bytes", q.ReservedBytes, q.ByteLimit, q.RegularReservedBytes, q.RegularByteLimit),
			"Input and forwarding payload reservations may overlap; never add them.")
	}
	if q := value.ForwardingPayload; q == nil || q.OwnerEpoch == "" || q.ReservedBytes > q.ByteLimit || q.BackingBytes > math.MaxUint64-q.CreditBytes || q.BackingBytes+q.CreditBytes != q.ReservedBytes {
		lines = append(lines, "Forwarding payload reservation: unavailable")
	} else {
		lines = append(lines, "Forwarding payload owner epoch: "+displayEpoch(q.OwnerEpoch),
			fmt.Sprintf("Forwarding reserved bytes/limit: %d/%d = backing union %d + credit %d bytes; allocation groups %d", q.ReservedBytes, q.ByteLimit, q.BackingBytes, q.CreditBytes, q.AllocationGroups))
	}
	if q := value.BatchQueue; q == nil || q.OwnerEpoch == "" || q.Len > q.Capacity {
		lines = append(lines, "Packet batch queue: unavailable")
	} else {
		lines = append(lines, "Batch queue owner epoch: "+displayEpoch(q.OwnerEpoch),
			fmt.Sprintf("Approximate batch slots len/cap: %d/%d batches", q.Len, q.Capacity))
	}
	return lines
}

// Epochs are opaque remote text. Presentation bounds do not constrain identity.
func displayEpoch(epoch string) string {
	var out strings.Builder
	n := 0
	for _, r := range epoch {
		if n == 80 {
			out.WriteRune('…')
			break
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			r = ' '
		}
		out.WriteRune(r)
		n++
	}
	return out.String()
}
