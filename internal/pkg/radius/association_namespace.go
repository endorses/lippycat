package radius

import (
	"crypto/sha256"
	"encoding/binary"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
)

// AssociationNamespace is local association isolation, never transported source
// authority. Its zero value preserves the legacy explicit unscoped API.
type AssociationNamespace struct {
	digest          [32]byte
	explicit, known bool
}

// NewAssociationNamespace accepts only a supplied source and a closed checked
// path. Invalid explicit context preserves direct selection without association.
func NewAssociationNamespace(scope, prefix observationscope.Scope) AssociationNamespace {
	n := AssociationNamespace{explicit: true}
	_, indexKnown := scope.InterfaceIndex()
	_, domainKnown := scope.ObservationDomain()
	if !scope.Available() || scope.NodeID() == "" || (scope.InterfaceName() == "" && scope.InputFile() == "" && !indexKnown && !domainKnown) {
		return n
	}
	path, known := prefix.Encapsulation()
	if !known {
		return n
	}
	canonical, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
	if err != nil || canonical != prefix {
		return n
	}
	h := sha256.New()
	h.Write([]byte("radius-association-source-v1\x00"))
	for _, part := range []string{scope.LocalKey(), prefix.LocalKey()} {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(part)))
		h.Write(size[:])
		h.Write([]byte(part))
	}
	copy(n.digest[:], h.Sum(nil))
	n.known = true
	return n
}

// The fixed digest/flags stay charged with each retained transaction key.
func (n AssociationNamespace) retainedBytes() int64 {
	if n.explicit {
		return 34
	}
	return 0
}
