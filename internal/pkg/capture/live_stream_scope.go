package capture

import (
	"encoding/binary"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
)

// LiveStreamNamespace identifies physical live byte streams independently of
// logical call/media sharing. Missing source identities remain unavailable;
// the backend interface name is a real fallback fact, never a synthetic epoch.
// Derivation does not change the packet's immutable observation stamp.
func LiveStreamNamespace(packet gopacket.Packet, scope observationscope.Scope, interfaceName string) (string, error) {
	if scope.InputFile() != "" {
		return "", fmt.Errorf("live stream received file provenance: %w", observationscope.ErrInvalidScope)
	}
	if !scope.Available() && interfaceName == "" {
		return "", nil // Preserve callers with no physical source information.
	}
	facts := scope.Facts()
	if facts.InterfaceName == "" {
		facts.InterfaceName = interfaceName
	}
	physical, err := observationscope.New(facts)
	if err != nil {
		return "", fmt.Errorf("live stream physical source: %w", err)
	}
	version := physical.IPVersion()
	index, indexKnown := physical.InterfaceIndex()
	physical = originalRecordScope(physical, packet)
	if indexKnown {
		physical = physical.WithInterfaceIndex(index)
	}
	switch version {
	case observationscope.IPv4:
		physical = physical.WithOriginalIPv4()
	case observationscope.IPv6:
		physical = physical.WithOriginalIPv6()
	}
	var prefix observationscope.Scope
	if packet != nil {
		var ok bool
		prefix, ok = PacketEncapsulationScope(packet)
		if !ok {
			return "", fmt.Errorf("live stream encapsulation is unavailable: %w", observationscope.ErrInvalidScope)
		}
	}
	// Keep supplied facts and the checked analysis prefix independently. A
	// known-empty source stamp must not hide a VLAN or owned tunnel prefix.
	key := []byte("live-stream-v1\x00")
	for _, part := range []string{physical.LocalKey(), prefix.LocalKey()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(part)))
		key = append(key, part...)
	}
	return string(key), nil
}
