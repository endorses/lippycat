package eventanalysis

import (
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
)

// Local input and transported input share the flow tables and TCP assembler.
// Each has a separate expiry clock because the sender's capture time may be
// offset from local elapsed time.
type liveFlowRetention struct {
	local, remoteCapture, remoteReceived, remoteExpiry time.Time
	localKnown, remoteKnown                            bool
}

// BindNativeLiveTCPClock connects an installed capture source before ingress
// starts. A nil or replay clock leaves live retention on its configured clock.
func (r *Runtime) BindNativeLiveTCPClock(clock *observationclock.Clock) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if clock != nil && clock.Replay() {
		clock = nil
	}
	r.localSourceClock = clock
}

func (r *Runtime) separateLiveRetention() bool {
	return (r.localSourceClock != nil || r.cfg.NativeLiveTCPRetention) && r.domain == clockdomain.Live
}

const (
	localTCPPrefix  = "\x00L"
	remoteTCPPrefix = "\x00R"
)

func (r *Runtime) tcpNamespace(source Source, namespace string) string {
	if !r.separateLiveRetention() {
		return domainNamespace(r.domain, namespace)
	}
	if source.nativeLive {
		return localTCPPrefix + namespace
	}
	return remoteTCPPrefix + namespace
}

// flowRetentionDomain isolates summaries and reusable identities under the
// source clock used by TCP reassembly. Datagram protocol correlation keeps
// its own ordering and expiry semantics. All flows share capacity.
func (r *Runtime) flowRetentionDomain(source Source) clockdomain.Domain {
	if r.separateLiveRetention() {
		if source.nativeLive {
			return clockdomain.NativeLiveFlow
		}
		return clockdomain.RemoteLiveFlow
	}
	return r.domain
}

// Transported protocol state keeps the Live namespace, including the association
// ID format used when no native source clock is installed.
func protocolRetentionDomain(domain clockdomain.Domain, nativeLive bool) clockdomain.Domain {
	if nativeLive {
		return clockdomain.NativeLiveFlow
	}
	return domain
}

func (c *liveFlowRetention) observe(captureAt, received time.Time, local bool) {
	if !c.localKnown || received.After(c.local) {
		c.local, c.localKnown = received, true
	}
	if local {
		return
	}
	if !c.remoteKnown || captureAt.After(c.remoteExpiry) {
		c.remoteExpiry = captureAt
	}
	if !c.remoteKnown || captureAt.After(c.remoteCapture) {
		c.remoteCapture, c.remoteReceived, c.remoteKnown = captureAt, received, true
	}
}

func (c *liveFlowRetention) idle(now time.Time) {
	if c.localKnown && now.After(c.local) {
		c.local = now
	}
	if c.remoteKnown {
		at := c.remoteCapture.Add(now.Sub(c.remoteReceived))
		if at.After(c.remoteExpiry) {
			c.remoteExpiry = at
		}
	}
}

func (r *Runtime) expireLiveTCP() {
	if r.tcpAssembler == nil {
		return
	}
	idle := r.cfg.Connections.IdleTimeout
	if r.liveFlowClocks.localKnown {
		r.tcpAssembler.FlushCloseAtOrBeforeMatching(r.liveFlowClocks.local.Add(-idle), func(namespace string) bool {
			return strings.HasPrefix(namespace, localTCPPrefix)
		})
	}
	if r.liveFlowClocks.remoteKnown {
		r.tcpAssembler.FlushCloseAtOrBeforeMatching(r.liveFlowClocks.remoteExpiry.Add(-idle), func(namespace string) bool {
			return strings.HasPrefix(namespace, remoteTCPPrefix)
		})
	}
}
