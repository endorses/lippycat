package eventanalysis

import (
	"net/netip"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
)

func dnsRetentionDomain(domain clockdomain.Domain, nativeLive bool) clockdomain.Domain {
	if nativeLive {
		return clockdomain.NativeLiveFlow
	}
	return domain
}

// Correlation observes validated questions before output predicates run. Packet
// metadata cannot assert association, and association never grants selection.
func (r *Runtime) observeDNSCorrelation(domain clockdomain.Domain, env events.Envelope, metadata *data.DNSMetadata, completed *completedDNSMessage, scopes []string) {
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
		Domain: domain, Scope: scopes[0], Transport: env.Flow.Protocol,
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

// Elapsed live retention is shared by native TCP/UDP observations. Remote
// queries advance only when a capture timestamp was supplied;
// remote detector evidence can also use its existing arrival-time fallback.
func (r *Runtime) expireDNS() {
	if r.separateLiveRetention() {
		if r.liveFlowClocks.localKnown {
			if r.dnsQueries != nil {
				r.dnsQueries.AdvanceDomain(clockdomain.NativeLiveFlow, r.liveFlowClocks.local)
			}
			if r.dnsTunneling != nil {
				r.dnsTunneling.ExpireDomain(clockdomain.NativeLiveFlow, r.liveFlowClocks.local)
			}
		}
		if r.dnsTunneling != nil && r.liveFlowClocks.remoteKnown {
			r.dnsTunneling.ExpireDomain(clockdomain.Live, r.liveFlowClocks.remoteExpiry)
		}
	} else if r.dnsTunneling != nil {
		r.dnsTunneling.ExpireDomain(r.domain, r.expiryWatermark)
	}
}

func (s *applicationStream) forgetDNSQueries() {
	if s.runtime.dnsQueries != nil && s.dnsGeneration != 0 {
		domain := dnsRetentionDomain(s.domain, s.nativeLive)
		s.runtime.dnsQueries.ForgetGenerationDomain(domain, s.dnsGeneration)
	}
}
