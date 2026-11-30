package eventanalysis

import (
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
)

// selectDomain changes only the clock view, under Runtime.mu. All bounded
// owners stay shared. Callbacks retain their immutable originating domain:
// global pressure can retire a sibling while processing another domain.
func (r *Runtime) selectDomain(domain clockdomain.Domain) func() {
	previous := r.domain
	if previous == domain {
		return func() {}
	}
	r.clocks[previous] = r.runtimeClock
	r.runtimeClock = r.clocks[domain]
	r.domain = domain
	return func() {
		r.clocks[r.domain] = r.runtimeClock
		r.runtimeClock = r.clocks[previous]
		r.domain = previous
	}
}

func infoDomain(source Source, info capture.PacketInfo) clockdomain.Domain {
	if source.InputFile != "" || source.ObservationScope.InputFile() != "" || info.SourcePath != "" || info.Provenance != nil || info.ObservationScope.InputFile() != "" {
		return clockdomain.Replay
	}
	return clockdomain.Live
}

func domainNamespace(domain clockdomain.Domain, namespace string) string {
	return domain.Prefix() + namespace
}

func (r *Runtime) matchesDomain() func(string) bool {
	domain := r.domain
	prefix := domain.Prefix()
	return func(namespace string) bool { return strings.HasPrefix(namespace, prefix) }
}

// EOFDomain finalizes only one local clock domain. It does not stop the live
// timer, replace shared owners, or reset their aggregate resource accounting.
func (r *Runtime) EOFDomain(domain clockdomain.Domain) {
	if !domain.Valid() {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed || (domain == clockdomain.Replay && r.preparedReplayOwner != (preparedReplayOwner{})) {
		// Unscoped native EOF cannot finalize an owned prepared timeline.
		return
	}
	restore := r.selectDomain(domain)
	defer restore()
	r.eofSelectedDomain(true)
}

func (r *Runtime) eofSelectedDomain(clearIdentity bool) {
	if r.tcpAssembler != nil {
		r.tcpAssembler.FlushAllMatching(r.matchesDomain())
	}
	closeFlows := func(domain clockdomain.Domain) {
		for _, ev := range r.connections.CloseDomain(domain) {
			r.emitConnection(ev)
		}
		if clearIdentity {
			r.identity.CloseDomain(domain)
		}
	}
	closeFlows(r.domain)
	if r.separateLiveRetention() {
		closeFlows(clockdomain.NativeLiveFlow)
		closeFlows(clockdomain.RemoteLiveFlow)
	}
	if r.dnsTunneling != nil {
		r.dnsTunneling.ResetDomain(r.domain)
		if r.separateLiveRetention() {
			r.dnsTunneling.ResetDomain(clockdomain.NativeLiveFlow)
		}
	}
	r.dhcp.ResetDomain(r.domain)
	r.ntp.ResetDomain(r.domain)
	r.inventory.ResetDomain(r.domain)
	if r.dnsQueries != nil {
		r.dnsQueries.ResetDomain(r.domain)
		if r.separateLiveRetention() {
			r.dnsQueries.ResetDomain(clockdomain.NativeLiveFlow)
		}
	}
	r.resetSelectedClock()
	r.domainGeneration[r.domain]++
	r.associationValid = false
}

// ReplayProgress is an explicit local-only convenience for ordered source
// progress, including records excluded before analysis admission.
func (r *Runtime) ReplayProgress(at time.Time) { r.ExpireDomain(at, clockdomain.Replay) }
