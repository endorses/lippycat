package eventanalysis

import "time"

// Existing native-analysis bounds are shared by capture adapters that reuse the
// same framing implementation. They are behavior defaults, not performance gates.
const (
	DefaultMaxConnections          = 100000
	DefaultConnectionIdleTimeout   = 5 * time.Minute
	MaxReassembledApplicationBytes = 1 << 20
)
