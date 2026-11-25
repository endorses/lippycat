// Package packetqueuetelemetry carries bounded queue-owner observations. The
// populations overlap; they are not packet loss, heap usage, or values to sum.
package packetqueuetelemetry

import (
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
)

const Version uint32 = 2

type Capture struct {
	OwnerEpoch                                                                  string
	RegularLen, RegularCapacity, SIPLen, SIPCapacity, OutputLen, OutputCapacity uint64
}
type InputPayload struct {
	OwnerEpoch                                                       string
	ReservedBytes, ByteLimit, RegularReservedBytes, RegularByteLimit uint64
}
type ForwardingPayload struct {
	MetadataBytes                                                         *uint64
	OwnerEpoch                                                            string
	ReservedBytes, ByteLimit, BackingBytes, CreditBytes, AllocationGroups uint64
}
type BatchQueue struct {
	OwnerEpoch    string
	Len, Capacity uint64
}
type Snapshot struct {
	Version           uint32
	Holdings          []*Holding
	HoldingsAvailable *bool
	Capture           *Capture
	InputPayload      *InputPayload
	ForwardingPayload *ForwardingPayload
	BatchQueue        *BatchQueue
}

func ToProto(s *Snapshot) *data.PacketQueueTelemetry {
	if s == nil {
		return nil
	}
	v := &data.PacketQueueTelemetry{Version: s.Version, HoldingsAvailable: cloneBool(s.HoldingsAvailable)}
	if !validHoldingShape(s.Holdings, func(h *Holding) (data.PacketHoldingKind, bool) {
		if h == nil {
			return 0, false
		}
		return h.Kind, true
	}) {
		v.HoldingsAvailable = boolPointer(false)
	} else {
		for _, h := range s.Holdings {
			if h != nil {
				v.Holdings = append(v.Holdings, &data.PacketHoldingObservation{Kind: h.Kind, OwnerEpoch: strings.Clone(h.OwnerEpoch), ActiveOwners: h.ActiveOwners, Available: h.Available, PacketProducts: h.PacketProducts, PacketCapacity: cloneUint64(h.PacketCapacity), BatchSlots: h.BatchSlots, BatchCapacity: cloneUint64(h.BatchCapacity)})
			}
		}
	}
	if q := s.Capture; q != nil {
		v.Capture = &data.CapturePacketQueues{OwnerEpoch: strings.Clone(q.OwnerEpoch), RegularLen: q.RegularLen, RegularCapacity: q.RegularCapacity, SipLen: q.SIPLen, SipCapacity: q.SIPCapacity, OutputLen: q.OutputLen, OutputCapacity: q.OutputCapacity}
	}
	if q := s.InputPayload; q != nil {
		v.InputPayload = &data.CaptureInputPayloadReservation{OwnerEpoch: strings.Clone(q.OwnerEpoch), ReservedBytes: q.ReservedBytes, ByteLimit: q.ByteLimit, RegularReservedBytes: q.RegularReservedBytes, RegularByteLimit: q.RegularByteLimit}
	}
	if q := s.ForwardingPayload; q != nil {
		v.ForwardingPayload = &data.ForwardingPayloadReservation{OwnerEpoch: strings.Clone(q.OwnerEpoch), ReservedBytes: q.ReservedBytes, ByteLimit: q.ByteLimit, BackingBytes: q.BackingBytes, CreditBytes: q.CreditBytes, AllocationGroups: q.AllocationGroups, MetadataBytes: cloneUint64(q.MetadataBytes)}
	}
	if q := s.BatchQueue; q != nil {
		v.BatchQueue = &data.PacketBatchQueue{OwnerEpoch: strings.Clone(q.OwnerEpoch), Len: q.Len, Capacity: q.Capacity}
	}
	return v
}

// FromProto preserves known future-version fields without qualifying them.
// Neither conversion retains unknown protobuf backing or producer pointers.
func FromProto(v *data.PacketQueueTelemetry) *Snapshot {
	if v == nil {
		return nil
	}
	s := &Snapshot{Version: v.Version, HoldingsAvailable: cloneBool(v.HoldingsAvailable)}
	if !validHoldingShape(v.Holdings, func(h *data.PacketHoldingObservation) (data.PacketHoldingKind, bool) {
		if h == nil {
			return 0, false
		}
		return h.Kind, true
	}) {
		s.HoldingsAvailable = boolPointer(false)
	} else {
		for _, h := range v.Holdings {
			if h != nil {
				s.Holdings = append(s.Holdings, &Holding{Kind: h.Kind, OwnerEpoch: strings.Clone(h.OwnerEpoch), ActiveOwners: h.ActiveOwners, Available: h.Available, PacketProducts: h.PacketProducts, PacketCapacity: cloneUint64(h.PacketCapacity), BatchSlots: h.BatchSlots, BatchCapacity: cloneUint64(h.BatchCapacity)})
			}
		}
	}
	if q := v.Capture; q != nil {
		s.Capture = &Capture{OwnerEpoch: strings.Clone(q.OwnerEpoch), RegularLen: q.RegularLen, RegularCapacity: q.RegularCapacity, SIPLen: q.SipLen, SIPCapacity: q.SipCapacity, OutputLen: q.OutputLen, OutputCapacity: q.OutputCapacity}
	}
	if q := v.InputPayload; q != nil {
		s.InputPayload = &InputPayload{OwnerEpoch: strings.Clone(q.OwnerEpoch), ReservedBytes: q.ReservedBytes, ByteLimit: q.ByteLimit, RegularReservedBytes: q.RegularReservedBytes, RegularByteLimit: q.RegularByteLimit}
	}
	if q := v.ForwardingPayload; q != nil {
		s.ForwardingPayload = &ForwardingPayload{OwnerEpoch: strings.Clone(q.OwnerEpoch), ReservedBytes: q.ReservedBytes, ByteLimit: q.ByteLimit, BackingBytes: q.BackingBytes, CreditBytes: q.CreditBytes, AllocationGroups: q.AllocationGroups, MetadataBytes: cloneUint64(q.MetadataBytes)}
	}
	if q := v.BatchQueue; q != nil {
		s.BatchQueue = &BatchQueue{OwnerEpoch: strings.Clone(q.OwnerEpoch), Len: q.Len, Capacity: q.Capacity}
	}
	return s
}

// Clone copies only the bounded known diagnostic fields, including for future
// versions. It never borrows unknown raw data or interprets unsupported versions.
func Clone(v *data.PacketQueueTelemetry) *data.PacketQueueTelemetry { return ToProto(FromProto(v)) }

func Valid(v *data.PacketQueueTelemetry) bool {
	return v != nil && (v.Version == 1 || v.Version == Version)
}

func cloneUint64(v *uint64) *uint64 {
	if v == nil {
		return nil
	}
	out := *v
	return &out
}

func cloneBool(v *bool) *bool {
	if v == nil {
		return nil
	}
	return boolPointer(*v)
}
func boolPointer(v bool) *bool { return &v }

func validHoldingShape[T any](holdings []T, kind func(T) (data.PacketHoldingKind, bool)) bool {
	if len(holdings) > HoldingKinds {
		return false
	}
	seen := [HoldingKinds]bool{}
	for _, h := range holdings {
		k, ok := kind(h)
		if !ok || k < 1 || k > HoldingKinds || seen[int(k)-1] {
			return false
		}
		seen[int(k)-1] = true
	}
	return true
}
