//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/dns"
)

// DNSProcessor is the shared domain DNS analyzer used at the hunter edge.
type DNSProcessor = dns.Analyzer

// NewDNSProcessor creates the hunter's shared DNS analyzer.
func NewDNSProcessor(detectTunneling bool) *DNSProcessor {
	return dns.NewAnalyzer(detectTunneling)
}

// NewDNSProcessorWithObservationClock shares the capture owner retention timeline.
func NewDNSProcessorWithObservationClock(enabled bool, clock *observationclock.Clock) *DNSProcessor {
	return dns.NewAnalyzerWithObservationClock(enabled, clock)
}
