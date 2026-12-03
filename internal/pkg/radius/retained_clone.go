package radius

import (
	"math"
	"strings"
	"unsafe"
)

// RetainedCloneSize returns the descriptor and backing-storage charge for
// CloneRetained, without allocating. Repeated aliases are charged separately:
// CloneRetained gives every slice and text field independent storage. Address
// zones are immutable runtime references and are conservatively charged for each
// address. Runtime-owned time locations are not clone-owned storage.
// The caller must keep the observation immutable between sizing and cloning.
func (o *Observation) RetainedCloneSize() (uint64, bool) {
	if o == nil {
		return 0, true
	}
	s := retainedSize{ok: true}
	s.add(uint64(unsafe.Sizeof(Observation{})))
	s.scope(o.Scope)
	s.bytes(len(o.Packet))
	s.bytes(len(o.Association.Status))
	s.bytes(len(o.Endpoints.Source.Addr().Zone()))
	s.bytes(len(o.Endpoints.Destination.Addr().Zone()))
	s.bytes(len(o.Endpoints.Client.Addr().Zone()))
	s.bytes(len(o.Endpoints.Server.Addr().Zone()))
	if m := o.Message; m != nil {
		s.add(uint64(unsafe.Sizeof(Message{})))
		s.bytes(len(m.Raw))
		s.items(len(m.Attributes), unsafe.Sizeof(Attribute{}))
		for _, a := range m.Attributes {
			s.bytes(len(a.Raw))
			s.bytes(len(a.Value))
			s.items(len(a.VendorAttributes), unsafe.Sizeof(VendorAttribute{}))
			for _, v := range a.VendorAttributes {
				s.bytes(len(v.Raw))
				s.bytes(len(v.Value))
			}
		}
	}
	s.items(len(o.NAS.IPv4), unsafe.Sizeof(o.NAS.IPv4[0]))
	s.items(len(o.NAS.IPv6), unsafe.Sizeof(o.NAS.IPv6[0]))
	for _, a := range o.NAS.IPv4 {
		s.bytes(len(a.Zone()))
	}
	for _, a := range o.NAS.IPv6 {
		s.bytes(len(a.Zone()))
	}
	s.byteValues(o.NAS.Identifiers)
	s.byteValues(o.NAS.PortIDs)
	s.byteValues(o.NAS.AgentCircuitIDs)
	s.references(o.Direct)
	s.references(o.Inherited)
	if !s.ok {
		return 0, false
	}
	return s.n, true
}

type retainedSize struct {
	n  uint64
	ok bool
}

func (s *retainedSize) add(n uint64) {
	if !s.ok || n > math.MaxUint64-s.n {
		s.ok = false
		return
	}
	s.n += n
}

func (s *retainedSize) bytes(n int) { s.items(n, 1) }

func (s *retainedSize) items(n int, size uintptr) {
	if n < 0 || (size != 0 && uint64(n) > math.MaxUint64/uint64(size)) {
		s.ok = false
		return
	}
	s.add(uint64(n) * uint64(size))
}

func (s *retainedSize) scope(scope CaptureScope) {
	s.bytes(len(scope.OriginNodeID))
	s.bytes(len(scope.SourceID))
	s.bytes(len(scope.OperatorScope))
	s.bytes(len(scope.ProfileRevision))
}

func (s *retainedSize) byteValues(values [][]byte) {
	s.items(len(values), unsafe.Sizeof([]byte{}))
	for _, value := range values {
		s.bytes(len(value))
	}
}

func (s *retainedSize) references(refs []AttributionReference) {
	s.items(len(refs), unsafe.Sizeof(AttributionReference{}))
	for _, ref := range refs {
		s.bytes(len(ref.LocalFilterID))
		s.bytes(len(ref.CriterionGroupID))
		s.bytes(len(ref.TaskID))
		s.scope(ref.Scope)
		s.items(len(ref.Criteria), unsafe.Sizeof(CriterionReference{}))
		for _, criterion := range ref.Criteria {
			s.bytes(len(criterion.TargetKind))
			s.bytes(len(criterion.FilterID))
			s.bytes(len(criterion.Value))
		}
	}
}

// CloneRetained copies the complete observation graph with exact-length slice
// backing and independently owned text, matching RetainedCloneSize. Immutable
// netip address zones and runtime-owned time locations remain shared.
func (o *Observation) CloneRetained() *Observation {
	result := o.CloneRetainedWithPacketBacking()
	if result != nil {
		result.Packet = retainedSlice(o.Packet)
	}
	return result
}

// CloneRetainedWithPacketBacking detaches the metadata graph while borrowing
// the immutable captured packet. The caller owns that packet's backing.
func (o *Observation) CloneRetainedWithPacketBacking() *Observation {
	if o == nil {
		return nil
	}
	result := *o
	result.Scope = retainedScope(o.Scope)
	result.Association.Status = AssociationStatus(strings.Clone(string(o.Association.Status)))
	if o.Message != nil {
		m := *o.Message
		m.Raw = retainedSlice(m.Raw)
		m.Attributes = retainedSlice(m.Attributes)
		for i := range m.Attributes {
			a := &m.Attributes[i]
			a.Raw = retainedSlice(a.Raw)
			a.Value = retainedSlice(a.Value)
			a.VendorAttributes = retainedSlice(a.VendorAttributes)
			for j := range a.VendorAttributes {
				v := &a.VendorAttributes[j]
				v.Raw = retainedSlice(v.Raw)
				v.Value = retainedSlice(v.Value)
			}
		}
		result.Message = &m
	}
	result.NAS.IPv4 = retainedSlice(o.NAS.IPv4)
	result.NAS.IPv6 = retainedSlice(o.NAS.IPv6)
	result.NAS.Identifiers = retainedByteValues(o.NAS.Identifiers)
	result.NAS.PortIDs = retainedByteValues(o.NAS.PortIDs)
	result.NAS.AgentCircuitIDs = retainedByteValues(o.NAS.AgentCircuitIDs)
	result.Direct = retainedReferences(o.Direct)
	result.Inherited = retainedReferences(o.Inherited)
	return &result
}

func retainedSlice[T any](source []T) []T {
	if source == nil {
		return nil
	}
	result := make([]T, len(source))
	copy(result, source)
	return result
}

func retainedScope(scope CaptureScope) CaptureScope {
	scope.OriginNodeID = strings.Clone(scope.OriginNodeID)
	scope.SourceID = strings.Clone(scope.SourceID)
	scope.OperatorScope = strings.Clone(scope.OperatorScope)
	scope.ProfileRevision = strings.Clone(scope.ProfileRevision)
	return scope
}

func retainedByteValues(values [][]byte) [][]byte {
	result := retainedSlice(values)
	for i := range result {
		result[i] = retainedSlice(result[i])
	}
	return result
}

func retainedReferences(refs []AttributionReference) []AttributionReference {
	result := retainedSlice(refs)
	for i := range result {
		r := &result[i]
		r.LocalFilterID = strings.Clone(r.LocalFilterID)
		r.CriterionGroupID = strings.Clone(r.CriterionGroupID)
		r.TaskID = strings.Clone(r.TaskID)
		r.Scope = retainedScope(r.Scope)
		r.Criteria = retainedSlice(r.Criteria)
		for j := range r.Criteria {
			c := &r.Criteria[j]
			c.TargetKind = strings.Clone(c.TargetKind)
			c.FilterID = strings.Clone(c.FilterID)
			c.Value = retainedSlice(c.Value)
		}
	}
	return result
}
