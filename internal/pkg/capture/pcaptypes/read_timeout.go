package pcaptypes

import (
	"fmt"
	"math"
	"time"
)

const DefaultPcapReadTimeoutMS = 200
const MaxPcapReadTimeoutMS = math.MaxInt32

// ResolveReadTimeout validates milliseconds before libpcap's signed C int
// conversion. Zero selects the established default; this is a configured read
// timeout, not a guarantee about operating-system wakeup timing.
func ResolveReadTimeout(milliseconds int) (time.Duration, error) {
	if milliseconds < 0 || milliseconds > MaxPcapReadTimeoutMS {
		return 0, fmt.Errorf("pcap_timeout_ms must be between 0 and %d milliseconds (0 uses %d)", MaxPcapReadTimeoutMS, DefaultPcapReadTimeoutMS)
	}
	if milliseconds == 0 {
		milliseconds = DefaultPcapReadTimeoutMS
	}
	return time.Duration(milliseconds) * time.Millisecond, nil
}
