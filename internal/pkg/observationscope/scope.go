// Package observationscope holds immutable, local observation facts. Scope
// describes provenance; it supplies neither authorization nor correlation policy.
package observationscope

import (
	"encoding/binary"
	"errors"
	"strings"
	"unicode/utf8"
)

// These are local metadata representability bounds, not capture limits or
// performance acceptance targets. Oversized facts are rejected, never truncated.
const (
	MaxIdentifierBytes           = 4096
	MaxEncapsulationLayers       = 16
	MaxEncapsulationBytes        = MaxEncapsulationLayers * vxlanLayerBytes
	UnknownIPVersion       uint8 = 0
	IPv4                   uint8 = 4
	IPv6                   uint8 = 6
)

var ErrInvalidScope = errors.New("invalid observation scope")

// Facts contains only supplied facts. Empty strings and unknown numeric fields
// remain unavailable. Backend interface indices and file interface IDs have
// separate namespaces; zero may be explicitly known in either namespace.
type Facts struct {
	NodeID, ProducerSessionID, CaptureEpoch string
	InterfaceName, InputFile                string
	InterfaceIndex                          uint32
	InterfaceIndexKnown                     bool
	LiveHandleIndex                         uint32
	LiveHandleIndexKnown                    bool
	FileArgumentIndex                       uint32
	FileArgumentIndexKnown                  bool
	FileSectionID                           uint32
	FileSectionIDKnown                      bool
	FileInterfaceID                         uint32
	FileInterfaceIDKnown                    bool
	ObservationDomain                       uint32
	ObservationDomainKnown                  bool
	IPVersion                               uint8
	// Known empty encapsulation differs from unavailable encapsulation.
	EncapsulationKnown bool
	Layers             []Layer
}

// Scope is immutable and comparable by its facts. Its zero value is unavailable.
// The private string stores ordered layer facts compactly; it is not a wire or
// storage format. No layer array is embedded in every packet carrying a scope.
type Scope struct {
	nodeID, producerSessionID, captureEpoch string
	interfaceName, inputFile                string
	interfaceIndex                          uint32
	liveHandleIndex                         uint32
	fileArgumentIndex                       uint32
	fileSectionID                           uint32
	fileInterfaceID                         uint32
	observationDomain                       uint32
	interfaceIndexKnown                     bool
	liveHandleIndexKnown                    bool
	fileArgumentIndexKnown                  bool
	fileSectionIDKnown                      bool
	fileInterfaceIDKnown                    bool
	observationDomainKnown                  bool
	ipVersion                               uint8
	encapsulationKnown                      bool
	layers                                  string
}

// New copies supplied facts without filling absent identities or deriving
// correlation-sharing rules. Zero facts return the unavailable zero value.
func New(f Facts) (Scope, error) {
	for _, identifier := range []string{f.NodeID, f.ProducerSessionID, f.CaptureEpoch, f.InterfaceName, f.InputFile} {
		if len(identifier) > MaxIdentifierBytes || !utf8.ValidString(identifier) {
			return Scope{}, ErrInvalidScope
		}
	}
	if (!f.InterfaceIndexKnown && f.InterfaceIndex != 0) ||
		(!f.LiveHandleIndexKnown && f.LiveHandleIndex != 0) ||
		(!f.FileArgumentIndexKnown && f.FileArgumentIndex != 0) ||
		(!f.FileSectionIDKnown && f.FileSectionID != 0) ||
		(!f.FileInterfaceIDKnown && f.FileInterfaceID != 0) ||
		(!f.ObservationDomainKnown && f.ObservationDomain != 0) ||
		(f.IPVersion != UnknownIPVersion && f.IPVersion != IPv4 && f.IPVersion != IPv6) ||
		(!f.EncapsulationKnown && len(f.Layers) != 0) || len(f.Layers) > MaxEncapsulationLayers {
		return Scope{}, ErrInvalidScope
	}
	layers, err := encodeLayers(f.Layers)
	if err != nil {
		return Scope{}, err
	}
	return Scope{
		nodeID: strings.Clone(f.NodeID), producerSessionID: strings.Clone(f.ProducerSessionID), captureEpoch: strings.Clone(f.CaptureEpoch),
		interfaceName: strings.Clone(f.InterfaceName), inputFile: strings.Clone(f.InputFile),
		interfaceIndex: f.InterfaceIndex, interfaceIndexKnown: f.InterfaceIndexKnown,
		liveHandleIndex: f.LiveHandleIndex, liveHandleIndexKnown: f.LiveHandleIndexKnown,
		fileArgumentIndex: f.FileArgumentIndex, fileArgumentIndexKnown: f.FileArgumentIndexKnown,
		fileSectionID: f.FileSectionID, fileSectionIDKnown: f.FileSectionIDKnown,
		fileInterfaceID: f.FileInterfaceID, fileInterfaceIDKnown: f.FileInterfaceIDKnown,
		observationDomain: f.ObservationDomain, observationDomainKnown: f.ObservationDomainKnown,
		ipVersion: f.IPVersion, encapsulationKnown: f.EncapsulationKnown, layers: layers,
	}, nil
}

func (s Scope) Available() bool           { return s != (Scope{}) }
func (s Scope) NodeID() string            { return s.nodeID }
func (s Scope) ProducerSessionID() string { return s.producerSessionID }
func (s Scope) CaptureEpoch() string      { return s.captureEpoch }
func (s Scope) InterfaceName() string     { return s.interfaceName }
func (s Scope) InputFile() string         { return s.inputFile }
func (s Scope) IPVersion() uint8          { return s.ipVersion }

// RetainedTextBytes reports the identifier and private encoded-layer byte
// lengths without decoding or allocating. It excludes the fixed Scope
// descriptor. Copies of a Scope share immutable text; callers accounting
// multiple references must choose their own ownership/deduplication boundary.
func (s Scope) RetainedTextBytes() int {
	return len(s.nodeID) + len(s.producerSessionID) + len(s.captureEpoch) +
		len(s.interfaceName) + len(s.inputFile) + len(s.layers)
}

// LocalKey preserves every scope fact in an exact, length-delimited namespace.
// It is not a digest, display value, authorization, wire or storage format.
// Encapsulation uses the owned private encoding rather than a serialization of
// Layer's intentionally unexported fields.
func (s Scope) LocalKey() string {
	key := []byte("observation-scope-v1\x00")
	for _, text := range []string{s.nodeID, s.producerSessionID, s.captureEpoch, s.interfaceName, s.inputFile, s.layers} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(text)))
		key = append(key, text...)
	}
	for _, number := range []struct {
		value uint32
		known bool
	}{{s.interfaceIndex, s.interfaceIndexKnown}, {s.fileArgumentIndex, s.fileArgumentIndexKnown}, {s.fileSectionID, s.fileSectionIDKnown}, {s.fileInterfaceID, s.fileInterfaceIDKnown}, {s.observationDomain, s.observationDomainKnown}} {
		if number.known {
			key = append(key, 1)
		} else {
			key = append(key, 0)
		}
		key = binary.BigEndian.AppendUint32(key, number.value)
	}
	key = append(key, s.ipVersion)
	if s.encapsulationKnown {
		key = append(key, 1)
	} else {
		key = append(key, 0)
	}
	// The optional slot preserves existing scope keys byte for byte while
	// distinguishing verified live readers using the same interface name.
	if s.liveHandleIndexKnown {
		key = append(key, 1)
		key = binary.BigEndian.AppendUint32(key, s.liveHandleIndex)
	}
	return string(key)
}

// WithOriginalIPv4 records the original input frame's outer IP version. For a
// reassembled view this is the completing frame, not every contributing frame.
// An unavailable scope remains unavailable.
func (s Scope) WithOriginalIPv4() Scope {
	if s.Available() {
		s.ipVersion = IPv4
	}
	return s
}

// WithOriginalIPv6 is the IPv6 counterpart of WithOriginalIPv4.
func (s Scope) WithOriginalIPv6() Scope {
	if s.Available() {
		s.ipVersion = IPv6
	}
	return s
}

// WithInterfaceIndex records a supplied physical interface index, including a
// known zero when the caller's backend defines one. It never infers an index
// from a name or file interface ID. An unavailable scope remains unavailable.
func (s Scope) WithInterfaceIndex(index uint32) Scope {
	if s.Available() {
		s.interfaceIndex = index
		s.interfaceIndexKnown = true
	}
	return s
}

func (s Scope) InterfaceIndex() (uint32, bool) {
	return s.interfaceIndex, s.interfaceIndexKnown
}
func (s Scope) LiveHandleIndex() (uint32, bool) { return s.liveHandleIndex, s.liveHandleIndexKnown }
func (s Scope) FileArgumentIndex() (uint32, bool) {
	return s.fileArgumentIndex, s.fileArgumentIndexKnown
}
func (s Scope) FileSectionID() (uint32, bool) { return s.fileSectionID, s.fileSectionIDKnown }
func (s Scope) FileInterfaceID() (uint32, bool) {
	return s.fileInterfaceID, s.fileInterfaceIDKnown
}
func (s Scope) ObservationDomain() (uint32, bool) {
	return s.observationDomain, s.observationDomainKnown
}

// Encapsulation returns a detached ordered layer slice and its availability.
func (s Scope) Encapsulation() ([]Layer, bool) {
	return decodeLayers(s.layers), s.encapsulationKnown
}

// Facts returns a detached construction value; editing its fields or layers
// cannot change this scope or another packet holding a copy of it.
func (s Scope) Facts() Facts {
	return Facts{
		NodeID: s.nodeID, ProducerSessionID: s.producerSessionID, CaptureEpoch: s.captureEpoch,
		InterfaceName: s.interfaceName, InputFile: s.inputFile,
		InterfaceIndex: s.interfaceIndex, InterfaceIndexKnown: s.interfaceIndexKnown,
		LiveHandleIndex: s.liveHandleIndex, LiveHandleIndexKnown: s.liveHandleIndexKnown,
		FileArgumentIndex: s.fileArgumentIndex, FileArgumentIndexKnown: s.fileArgumentIndexKnown,
		FileSectionID: s.fileSectionID, FileSectionIDKnown: s.fileSectionIDKnown,
		FileInterfaceID: s.fileInterfaceID, FileInterfaceIDKnown: s.fileInterfaceIDKnown,
		ObservationDomain: s.observationDomain, ObservationDomainKnown: s.observationDomainKnown,
		IPVersion: s.ipVersion, EncapsulationKnown: s.encapsulationKnown, Layers: decodeLayers(s.layers),
	}
}
