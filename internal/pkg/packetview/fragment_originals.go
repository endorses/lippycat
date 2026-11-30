package packetview

import (
	"encoding/binary"
	"errors"
	"math"
	"time"
	"unsafe"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// FragmentRecord describes one physical contributor in capture arrival order.
type FragmentRecord struct {
	Data            []byte
	Capture         gopacket.CaptureInfo
	LinkType        layers.LinkType
	PhysicalOrdinal uint64
	TimestampKnown  bool
}

// FragmentOriginals owns all physical records of a completed local datagram.
// The fixed directory and the bytes share one immutable allocation, so queue
// owners can account for the exact same extent during handoff.
type FragmentOriginals struct {
	data            []byte
	count           int
	physicalPolicy  uint64 // Process-local physical retention tag, outside the capture parser policy namespace.
	liveHandle      uint32
	liveHandleKnown bool
}

// FragmentDirectoryEntryBytes is the space needed per contributor in Data.
const FragmentDirectoryEntryBytes = 45

func NewFragmentOriginals(records []FragmentRecord) (*FragmentOriginals, error) {
	return packFragmentOriginals(records, 0)
}

// NewLiveFragmentOriginals binds the completed group to the source publication
// shared by its admitted physical records. This tag is local to the source.
func NewLiveFragmentOriginals(records []FragmentRecord, generation uint64) (*FragmentOriginals, error) {
	if generation == 0 {
		return nil, errors.New("live physical fragment generation unavailable")
	}
	return packFragmentOriginals(records, generation)
}

// NewLiveFragmentOriginalsOnHandle also records the capture handle's ordered
// slot within its activation. Slot zero is a known source identity.
func NewLiveFragmentOriginalsOnHandle(records []FragmentRecord, generation uint64, handle uint32) (*FragmentOriginals, error) {
	group, err := NewLiveFragmentOriginals(records, generation)
	if err != nil {
		return nil, err
	}
	group.liveHandle, group.liveHandleKnown = handle, true
	return group, nil
}

// LiveCaptureHandle reports the group's activation-local capture handle slot.
func (g *FragmentOriginals) LiveCaptureHandle() (uint32, bool) {
	if g == nil {
		return 0, false
	}
	return g.liveHandle, g.liveHandleKnown
}

func packFragmentOriginals(records []FragmentRecord, generation uint64) (*FragmentOriginals, error) {
	if len(records) == 0 || len(records) > math.MaxInt/FragmentDirectoryEntryBytes {
		return nil, errors.New("invalid physical fragment count")
	}
	size := len(records) * FragmentDirectoryEntryBytes
	for i, r := range records {
		ci := r.Capture
		if len(r.Data) == 0 || ci.CaptureLength != len(r.Data) || ci.Length < ci.CaptureLength || uint64(ci.Length) > math.MaxUint32 {
			return nil, errors.New("invalid physical fragment lengths")
		}
		if ci.InterfaceIndex < 0 || uint64(ci.InterfaceIndex) > math.MaxUint32 || len(r.Data) > math.MaxInt-size {
			return nil, errors.New("physical fragment group exceeds addressable bounds")
		}
		if i > 0 && (r.PhysicalOrdinal <= records[i-1].PhysicalOrdinal || r.LinkType != records[0].LinkType || ci.InterfaceIndex != records[0].Capture.InterfaceIndex) {
			return nil, errors.New("physical fragment group changes arrival order or source framing")
		}
		size += len(r.Data)
	}
	g := &FragmentOriginals{data: make([]byte, size), count: len(records), physicalPolicy: generation}
	pos := len(records) * FragmentDirectoryEntryBytes
	for i, r := range records {
		h := g.data[i*FragmentDirectoryEntryBytes:]
		binary.LittleEndian.PutUint64(h, uint64(pos))
		binary.LittleEndian.PutUint32(h[8:], uint32(len(r.Data)))
		binary.LittleEndian.PutUint32(h[12:], uint32(r.Capture.Length))
		binary.LittleEndian.PutUint32(h[16:], uint32(r.Capture.InterfaceIndex))
		binary.LittleEndian.PutUint32(h[20:], uint32(r.LinkType))
		binary.LittleEndian.PutUint64(h[24:], r.PhysicalOrdinal)
		binary.LittleEndian.PutUint64(h[32:], uint64(r.Capture.Timestamp.Unix()))
		binary.LittleEndian.PutUint32(h[40:], uint32(r.Capture.Timestamp.Nanosecond()))
		if r.TimestampKnown {
			h[44] = 1
		}
		pos += copy(g.data[pos:], r.Data)
	}
	return g, nil
}

// PhysicalPolicyGeneration identifies the live policy observed for the group.
// Finite file groups have no live publisher and return zero.
func (g *FragmentOriginals) PhysicalPolicyGeneration() uint64 {
	if g == nil {
		return 0
	}
	return g.physicalPolicy
}

func (g *FragmentOriginals) Len() int {
	if g == nil {
		return 0
	}
	return g.count
}

// Data returns read-only packed backing for local ownership accounting. It is
// neither a network frame nor a portable encoding.
func (g *FragmentOriginals) Data() []byte {
	if g == nil {
		return nil
	}
	return g.data
}
func (g *FragmentOriginals) RetainedBytes() uint64 {
	if g == nil {
		return 0
	}
	return uint64(len(g.data)) + uint64(unsafe.Sizeof(*g))
}

// Record returns the physical facts and a read-only, capacity-clipped frame.
func (g *FragmentOriginals) Record(i int) ([]byte, layers.LinkType, gopacket.CaptureInfo, uint64, bool) {
	if i < 0 || i >= g.Len() {
		panic("physical fragment index out of range")
	}
	h := g.data[i*FragmentDirectoryEntryBytes:]
	start := int(binary.LittleEndian.Uint64(h))
	ci := gopacket.CaptureInfo{
		CaptureLength:  int(binary.LittleEndian.Uint32(h[8:])),
		Length:         int(binary.LittleEndian.Uint32(h[12:])),
		InterfaceIndex: int(binary.LittleEndian.Uint32(h[16:])),
		Timestamp:      time.Unix(int64(binary.LittleEndian.Uint64(h[32:])), int64(binary.LittleEndian.Uint32(h[40:]))).UTC(),
	}
	end := start + ci.CaptureLength
	return g.data[start:end:end], layers.LinkType(binary.LittleEndian.Uint32(h[20:])), ci, binary.LittleEndian.Uint64(h[24:]), h[44] != 0
}
