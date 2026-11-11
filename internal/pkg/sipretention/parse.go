package sipretention

import (
	"bytes"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/sip"
)

// ParseWorkspaceCost bounds the pure parser's owned Body/SDP arrays and its
// active string, split-field, header-map, and event workspace. The parser reads
// at most sip.MaxMessageSize. Logical map entries are counted, not allocator
// buckets; this is intentionally a conservative workspace reservation.
func ParseWorkspaceCost(payload []byte) (payloadBytes, metadataBytes uint64, err error) {
	payload = payload[:min(len(payload), sip.MaxMessageSize)]
	n := uint64(len(payload))
	lines := uint64(bytes.Count(payload, []byte{'\n'}) + 1)
	// Body and SDP each own at most the complete input. Header transformations,
	// tokenization and folded-header replacement coexist with borrowed fields;
	// reserve 32 input extents plus four string descriptors per split line.
	return 2 * n, 32*n + lines*uint64(unsafe.Sizeof([]byte{})+4*unsafe.Sizeof("")) + uint64(unsafe.Sizeof(sip.Event{})), nil
}
