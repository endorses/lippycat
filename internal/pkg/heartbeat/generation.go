// Package heartbeat defines the registration-scoped heartbeat fencing contract.
// Generations identify status ownership; they do not replace RPC authentication.
package heartbeat

import "fmt"

const (
	Version        uint32 = 1
	GenerationSize        = 32
)

// ValidateSelection accepts only the legacy empty tuple or the supported exact
// generation shape. It never includes generation bytes in diagnostic errors.
func ValidateSelection(version uint32, generation []byte) error {
	switch version {
	case 0:
		if len(generation) != 0 {
			return fmt.Errorf("legacy heartbeat registration must omit generation")
		}
	case Version:
		if len(generation) != GenerationSize {
			return fmt.Errorf("heartbeat generation must contain %d bytes", GenerationSize)
		}
	default:
		return fmt.Errorf("unsupported heartbeat generation version %d", version)
	}
	return nil
}
