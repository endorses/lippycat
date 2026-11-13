package dns

import (
	"encoding/binary"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
)

func queryPacketPrefix(packet gopacket.Packet) (observationscope.Scope, bool) {
	return capture.PacketEncapsulationScope(packet)
}
func queryNamespace(scope, prefix observationscope.Scope) string {
	key := []byte("dns-capture-v1\x00")
	for _, part := range []string{scope.LocalKey(), prefix.LocalKey()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(part)))
		key = append(key, part...)
	}
	return string(key)
}
func queryNamespaceWorkspace(scope, prefix observationscope.Scope) uint64 {
	// Each LocalKey has at most128 fixed bytes; replacement append backing and
	// string conversion coexist with the final length-delimited namespace.
	return uint64(scope.RetainedTextBytes()+prefix.RetainedTextBytes()+256) * 4
}
