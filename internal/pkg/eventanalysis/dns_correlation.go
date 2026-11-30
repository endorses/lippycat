package eventanalysis

import (
	"net/netip"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
)

// Correlation observes validated questions before output predicates run. Packet
// metadata cannot assert association, and association never grants selection.
func (r *Runtime) observeDNSCorrelation(env events.Envelope, metadata *data.DNSMetadata, completed *completedDNSMessage, scopes []string) {
	if r.dnsQueries == nil {
		return
	}
	metadata.CorrelatedQuery = false
	metadata.QueryResponseTimeMs = 0
	if completed == nil || len(scopes) == 0 || scopes[0] == "" {
		return
	}
	observedAt := env.Timestamp
	if !completed.timestampKnown {
		observedAt = time.Time{}
	}
	result := r.dnsQueries.Observe(dnsparser.CorrelationInput{
		Domain: r.domain, Scope: scopes[0], Transport: env.Flow.Protocol,
		Source:      netip.AddrPortFrom(env.Flow.SourceAddress, env.Flow.SourcePort),
		Destination: netip.AddrPortFrom(env.Flow.DestinationAddress, env.Flow.DestinationPort),
		Generation:  completed.generation, ID: uint16(metadata.TransactionId), Opcode: completed.opcode,
		QuestionIdentity: completed.question, QuestionCount: completed.questionCount,
		Response: metadata.IsResponse, ObservedAt: observedAt, TimestampKnown: completed.timestampKnown,
	})
	metadata.CorrelatedQuery = result.Correlated
	if result.Correlated {
		metadata.QueryResponseTimeMs = result.RTT.Milliseconds()
	}
}

// Capture clocks are independent of event-envelope fallback timestamps. Live
// idle expiry maps elapsed local time onto the last supplied capture watermark.
func (r *Runtime) advanceDNSCaptureClock(at time.Time) {
	if r.dnsQueries == nil {
		return
	}
	if !r.dnsCaptureKnown || at.After(r.dnsCaptureWatermark) {
		r.dnsCaptureWatermark = at
		r.dnsCaptureKnown = true
		if r.cfg.LiveExpiry && r.domain == clockdomain.Live {
			r.dnsCaptureReceived = r.liveExpiryNow()
			r.dnsCaptureReceivedKnown = true
		}
	}
	r.dnsQueries.AdvanceDomain(r.domain, at)
}

func (s *applicationStream) forgetDNSQueries() {
	if s.runtime.dnsQueries != nil && s.dnsGeneration != 0 {
		s.runtime.dnsQueries.ForgetGenerationDomain(s.domain, s.dnsGeneration)
	}
}
