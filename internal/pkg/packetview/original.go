package packetview

import (
	"errors"
	"math"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// OriginalRecord owns one physical observation and its bounded derivation
// recipe. Accessor bytes are read-only and remain valid for this owner lifetime.
// Ancillary referents and source authority stay with the separate local source.
type OriginalRecord struct {
	data    []byte
	capture gopacket.CaptureInfo
	link    layers.LinkType
	recipe  Recipe
}

func NewOriginalRecord(data []byte, link layers.LinkType, info gopacket.CaptureInfo, recipe Recipe) (*OriginalRecord, error) {
	if err := recipe.Validate(); err != nil {
		return nil, err
	}
	if info.CaptureLength != len(data) || info.CaptureLength < 0 || info.Length < info.CaptureLength {
		return nil, errors.New("original packet capture lengths are inconsistent")
	}
	owned := make([]byte, len(data))
	copy(owned, data)
	info.AncillaryData = nil
	return &OriginalRecord{data: owned, capture: info, link: link, recipe: recipe.Clone()}, nil
}
func (r *OriginalRecord) Data() []byte {
	if r == nil {
		return nil
	}
	return r.data
}
func (r *OriginalRecord) CaptureInfo() gopacket.CaptureInfo {
	if r == nil {
		return gopacket.CaptureInfo{}
	}
	return r.capture
}
func (r *OriginalRecord) LinkType() layers.LinkType {
	if r == nil {
		return 0
	}
	return r.link
}
func (r *OriginalRecord) Recipe() Recipe {
	if r == nil {
		return Recipe{}
	}
	return r.recipe.Clone()
}
func CloneOriginalRecord(r *OriginalRecord) (*OriginalRecord, error) {
	if r == nil {
		return nil, nil
	}
	return NewOriginalRecord(r.data, r.link, r.capture, r.recipe)
}
func RetainedOriginalRecordSize(r *OriginalRecord) (uint64, bool) {
	if r == nil {
		return 0, true
	}
	size := uint64(unsafe.Sizeof(*r))
	payload := uint64(len(r.data))
	steps := uint64(len(r.recipe.Steps)) * uint64(unsafe.Sizeof(Step{}))
	if payload > math.MaxUint64-size || steps > math.MaxUint64-size-payload {
		return 0, false
	}
	return size + payload + steps, true
}

// RetainedPayloadBytes counts original storage once when the analysis view is
// a subslice of it, and adds independently allocated derived storage otherwise.
func (r *OriginalRecord) RetainedPayloadBytes(analysis []byte) (uint64, bool) {
	if r == nil {
		return uint64(len(analysis)), true
	}
	n := uint64(len(r.data))
	if len(analysis) == 0 {
		return n, true
	}
	if len(r.data) != 0 {
		original := uintptr(unsafe.Pointer(unsafe.SliceData(r.data)))
		current := uintptr(unsafe.Pointer(unsafe.SliceData(analysis)))
		if current >= original && current-original <= uintptr(len(r.data)) && uintptr(len(analysis)) <= uintptr(len(r.data))-(current-original) {
			return n, true
		}
	}
	if uint64(len(analysis)) > math.MaxUint64-n {
		return 0, false
	}
	return n + uint64(len(analysis)), true
}
