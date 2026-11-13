package captureadapter

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

const liveCorrelationPrefix = "native-live-correlation-v1:"

// LiveCorrelationKey separates local logical call generations while preserving
// explicitly shared mirror domains. It neither changes source facts nor grants
// packet selection or media authority. Unscoped legacy input keeps its identity.
func LiveCorrelationKey(envelope *pipeline.PacketEnvelope) (string, error) {
	if envelope == nil {
		return "", fmt.Errorf("live correlation requires packet provenance")
	}
	source := envelope.Source
	if source.Kind != pipeline.SourceLiveCapture || !source.ObservationScope.Available() {
		return "", nil
	}
	if !source.NativeCallDomainKnown && source.NativeCallDomain != 0 {
		return "", observationscope.ErrInvalidScope
	}
	facts := source.ObservationScope.Facts()
	if facts.InputFile != "" || facts.FileArgumentIndexKnown || facts.FileSectionIDKnown || facts.FileInterfaceIDKnown {
		return "", observationscope.ErrInvalidScope
	}
	if err := ValidateNativeEncapsulationScope(source.NativeEncapsulationScope); err != nil {
		return "", err
	}
	if source.NativeCallDomainKnown || facts.ObservationDomainKnown {
		facts.InterfaceName, facts.InterfaceIndex, facts.InterfaceIndexKnown = "", 0, false
	}
	// A logical SIP/media or SMS owner can span IP families; endpoint
	// validation and physical stream namespaces retain their actual families.
	facts.IPVersion = 0
	scope, err := observationscope.New(facts)
	if err != nil {
		return "", err
	}
	key := []byte(liveCorrelationPrefix)
	for _, part := range []string{scope.LocalKey(), source.NativeEncapsulationScope.LocalKey()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(part)))
		key = append(key, part...)
	}
	if source.NativeCallDomainKnown {
		key = append(key, 1)
	} else {
		key = append(key, 0)
	}
	key = binary.BigEndian.AppendUint32(key, source.NativeCallDomain)
	digest := sha256.Sum256(key)
	return liveCorrelationPrefix + hex.EncodeToString(digest[:]), nil
}

// ValidateNativeEncapsulationScope accepts only a known checked prefix, without
// any source, interface, file, domain or IP-version facts hidden in the carrier.
func ValidateNativeEncapsulationScope(scope observationscope.Scope) error {
	layers, known := scope.Encapsulation()
	if !known {
		return fmt.Errorf("native encapsulation unavailable: %w", observationscope.ErrInvalidScope)
	}
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: layers})
	if err != nil {
		return err
	}
	if prefix != scope {
		return fmt.Errorf("native encapsulation contains source facts: %w", observationscope.ErrInvalidScope)
	}
	return nil
}

// ValidLiveCorrelationKey checks the closed private digest representation.
func ValidLiveCorrelationKey(key string) bool {
	if !strings.HasPrefix(key, liveCorrelationPrefix) {
		return false
	}
	encoded := strings.TrimPrefix(key, liveCorrelationPrefix)
	if len(encoded) != sha256.Size*2 {
		return false
	}
	for _, b := range encoded {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return false
		}
	}
	return true
}
