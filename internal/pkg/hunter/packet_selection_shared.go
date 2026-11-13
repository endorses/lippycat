//go:build hunter || tap || all

package hunter

import (
	"errors"
	"net/netip"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
)

var errHTTPSelectionLimit = errors.New("http selection exceeds supplied metadata limit")

type httpSelectionIdentity struct {
	id       string
	lifetime [32]byte
}

// Charge fixed descriptors and exact owned text before allocating or copying.
// There is no auxiliary policy-sized map or match-ID list on the capture path.
func chargeHTTPSelection(total *int, limit int, amounts ...int) bool {
	for _, amount := range amounts {
		if amount < 0 || *total > limit || amount > limit-*total {
			return false
		}
		*total += amount
	}
	return true
}

func httpPacketAddresses(info capture.PacketInfo) (source, destination netip.Addr) {
	if network := info.Packet.NetworkLayer(); network != nil {
		source, _ = netip.AddrFromSlice(network.NetworkFlow().Src().Raw())
		destination, _ = netip.AddrFromSlice(network.NetworkFlow().Dst().Raw())
		source, destination = source.Unmap(), destination.Unmap()
	}
	return source, destination
}

// The charge describes owned logical evidence: map headers, entries and their
// owned ID text, the owner slice and forwarding closure. Go allocator overhead
// is deliberately not represented as physical-memory accounting.
const httpProofMapBytes = int(unsafe.Sizeof(capturepolicy.FilterSelectionProof{}))
const httpProofEntryBytes = int(unsafe.Sizeof(httpSelectionIdentity{}))

// packetGroupedBaseBudget charges the shared retained representation and both
// the map-valued owner slice elements and their logical map headers.
func packetGroupedBaseBudget(ownerCount, limit, representationBytes int) (int, error) {
	total := 0
	if ownerCount < 0 || !chargeHTTPSelection(&total, limit, representationBytes, httpProofMapBytes) || ownerCount > (limit-total)/httpProofMapBytes {
		return 0, errHTTPSelectionLimit
	}
	if !chargeHTTPSelection(&total, limit, ownerCount*httpProofMapBytes) || ownerCount > (limit-total)/httpProofMapBytes || !chargeHTTPSelection(&total, limit, ownerCount*httpProofMapBytes) {
		return 0, errHTTPSelectionLimit
	}
	return total, nil
}
