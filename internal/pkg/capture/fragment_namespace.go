package capture

import (
	"encoding/binary"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
)

// fragmentNamespace stops at the fragmented network header. Inspecting the
// whole decoded packet would include inner tunnels visible only in fragment0.
func fragmentNamespace(packet gopacket.Packet, target gopacket.Layer, backend string) (string, error) {
	prefix, _, ok := espPacketPrefix(packet, target)
	if !ok {
		return "", fmt.Errorf("fragment physical encapsulation is unavailable: %w", observationscope.ErrInvalidScope)
	}
	facts := PacketObservationScope(packet).Facts()
	if facts.InterfaceName == "" {
		facts.InterfaceName = backend
	}
	source, err := observationscope.New(facts)
	if err != nil {
		return "", fmt.Errorf("fragment physical source is unrepresentable: %w", err)
	}
	key := []byte("capture-fragment-v1\x00")
	for _, part := range []string{source.LocalKey(), prefix.LocalKey()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(part)))
		key = append(key, part...)
	}
	return string(key), nil
}
