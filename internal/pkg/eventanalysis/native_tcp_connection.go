package eventanalysis

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/endorses/lippycat/internal/pkg/events"
)

// ObserveSelectedTCPConnection accounts for a fully verified native SIP
// group. The caller owns selection and the physical capture source. Every
// contributor can update the connection, including noninitial IP fragments.
func (r *Runtime) ObserveSelectedTCPConnection(source Source, group capture.VerifiedTCPConnection, progress time.Time, progressKnown bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	domain := clockdomain.Replay
	if group.Live() {
		domain = clockdomain.Live
	}
	return r.observeSelectedTCPConnectionLocked(source, group, progress, progressKnown, domain, true)
}

// ObserveReceivedTCPConnection counts a verified transported SIP group in the
// receiver's remote live clock domain.
func (r *Runtime) ObserveReceivedTCPConnection(source Source, group capture.VerifiedTCPConnection) error {
	if !group.Live() {
		return fmt.Errorf("received TCP connection requires live contributors")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	return r.observeSelectedTCPConnectionLocked(source, group, time.Time{}, false, clockdomain.Live, false)
}

// ObservePreparedSelectedTCPConnection counts a verified file group inside
// the same admitted timeline as its logical packet product.
func (r *Runtime) ObservePreparedSelectedTCPConnection(owner string, source Source, info capture.PacketInfo, group capture.VerifiedTCPConnection) error {
	physical, err := validatePreparedPacket(info)
	if err != nil {
		return err
	}
	if group.Live() || group.Len() == 0 || info.ObservationScope != source.ObservationScope {
		return fmt.Errorf("verified TCP file connection differs from the prepared capture source")
	}
	for i := 0; i < group.Len(); i++ {
		if group.Record(i).Timestamp.After(info.ObservationTime) {
			return fmt.Errorf("TCP connection record exceeds prepared observation progress")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	domain := clockdomain.Replay
	if owner == "" {
		err = r.admitPreparedReplay(physical)
	} else {
		domain, err = r.preparedSessionDomain(owner, physical, true)
	}
	if err != nil {
		return err
	}
	return r.observeSelectedTCPConnectionLocked(source, group, info.ObservationTime, true, domain, false)
}

func (r *Runtime) observeSelectedTCPConnectionLocked(source Source, group capture.VerifiedTCPConnection, progress time.Time, progressKnown bool, domain clockdomain.Domain, native bool) error {
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	scope := source.ObservationScope
	if group.Len() == 0 || !scope.Available() || source.InputFile != scope.InputFile() {
		return fmt.Errorf("TCP connection requires verified contributors with a known capture source")
	}
	if group.Live() {
		if source.InputFile != "" || scope.CaptureEpoch() == "" || source.InterfaceName == "" || source.InterfaceName != scope.InterfaceName() {
			return fmt.Errorf("TCP connection requires a named live capture source")
		}
	} else if source.InputFile == "" {
		return fmt.Errorf("TCP connection requires a known file capture source")
	}
	if err := validateCheckedEncapsulation(group.Scope()); err != nil {
		return err
	}
	if source.CheckedEncapsulationScope.Available() && source.CheckedEncapsulationScope != group.Scope() {
		return fmt.Errorf("TCP connection differs from the checked source encapsulation")
	}
	source.CheckedEncapsulationScope = group.Scope()
	src, dst, srcPort, dstPort := group.Endpoints()
	meta := &data.PacketMetadata{SrcIp: src, DstIp: dst, SrcPort: uint32(srcPort), DstPort: uint32(dstPort), Transport: "tcp"}
	captureScope := source.CaptureScope
	if captureScope == "" {
		captureScope = events.CaptureScopeFiltered
	}
	partial := source.Partial || captureScope == events.CaptureScopeFiltered
	first := group.Record(0).Timestamp
	base, err := baseEnvelope(source, meta, first, captureScope, partial)
	if err != nil {
		return err
	}
	if domain == clockdomain.Replay && native {
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	source.nativeLive = native && r.separateLiveRetention()
	identityScope, err := r.observationIdentityScope(source, base)
	if err != nil {
		return fmt.Errorf("TCP connection identity scope: %w", err)
	}
	analysisScope := r.associationScope(source, base)
	if analysisScope == "" {
		return fmt.Errorf("TCP connection requires a known analysis scope")
	}

	newest := first
	for i := 1; i < group.Len(); i++ {
		if at := group.Record(i).Timestamp; at.After(newest) {
			newest = at
		}
	}
	// Advance the established capture frontier once. The entire group has one
	// admission decision, and its individual timestamps still bound the row.
	var observation *nativeObservation
	if native || !group.Live() {
		observation = &nativeObservation{progress: progress, progressKnown: !group.Live() && progressKnown}
	}
	r.advanceObservation(newest, true, observation)
	flowDomain := r.flowRetentionDomain(source)
	retention := &r.watermark
	switch flowDomain {
	case clockdomain.NativeLiveFlow:
		retention = &r.liveFlowClocks.local
	case clockdomain.RemoteLiveFlow:
		retention = &r.liveFlowClocks.remoteCapture
	}
	env, err := r.envelope(source, meta, first, captureScope, partial)
	if err != nil {
		return err
	}
	for i := 0; i < group.Len(); i++ {
		record := group.Record(i)
		env.Timestamp = record.Timestamp
		evicted, err := r.connections.Observe(conntrack.Observation{
			ClockDomain: flowDomain, IdentityScope: identityScope, IdentityScopeKnown: true,
			TimestampKnown: true, RetentionTime: retention, Envelope: env, AnalysisScope: analysisScope,
			IPBytes: record.IPBytes, PayloadBytes: record.PayloadBytes, Service: "sip",
			TCP: &conntrack.TCPFlags{SYN: record.SYN, ACK: record.ACK, FIN: record.FIN},
		})
		if err != nil {
			return fmt.Errorf("observe TCP connection: %w", err)
		}
		r.addOwnedCounter(&r.stats.Observed, 1)
		for _, ev := range evicted {
			r.emitConnection(ev)
		}
	}
	r.expireAfterBatch(newest)
	return nil
}
