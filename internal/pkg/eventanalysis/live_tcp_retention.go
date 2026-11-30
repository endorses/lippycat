package eventanalysis

import (
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
)

// Both kinds of live input use one bounded assembler. Their expiry cutoffs
// and namespace prefixes are separate because capture clocks on remote
// senders may be offset from the local elapsed clock.
type liveTCPRetention struct {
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

func (r *Runtime) separateLiveTCP() bool {
	return (r.localSourceClock != nil || r.cfg.NativeLiveTCPRetention) && r.domain == clockdomain.Live
}

const (
	localTCPPrefix  = "\x00L"
	remoteTCPPrefix = "\x00R"
)

func (r *Runtime) tcpNamespace(source Source, namespace string) string {
	if !r.separateLiveTCP() {
		return domainNamespace(r.domain, namespace)
	}
	if source.elapsedTCP {
		return localTCPPrefix + namespace
	}
	return remoteTCPPrefix + namespace
}

func (c *liveTCPRetention) observe(captureAt, received time.Time, local bool) {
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

func (c *liveTCPRetention) idle(now time.Time) {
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
	if r.liveTCP.localKnown {
		r.tcpAssembler.FlushCloseAtOrBeforeMatching(r.liveTCP.local.Add(-idle), func(namespace string) bool {
			return strings.HasPrefix(namespace, localTCPPrefix)
		})
	}
	if r.liveTCP.remoteKnown {
		r.tcpAssembler.FlushCloseAtOrBeforeMatching(r.liveTCP.remoteExpiry.Add(-idle), func(namespace string) bool {
			return strings.HasPrefix(namespace, remoteTCPPrefix)
		})
	}
}
