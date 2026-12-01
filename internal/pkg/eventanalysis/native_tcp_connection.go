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

// ObserveSelectedFiniteTCPConnection accounts for a fully verified native SIP
// group. The caller owns selection and the physical file timeline. Every
// contributor can update the connection, including noninitial IP fragments.
func (r *Runtime) ObserveSelectedFiniteTCPConnection(source Source, group capture.VerifiedFiniteTCPConnection, progress time.Time, progressKnown bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	scope := source.ObservationScope
	if group.Len() == 0 || !scope.Available() || source.InputFile == "" || source.InputFile != scope.InputFile() {
		return fmt.Errorf("TCP connection requires verified finite contributors with a known capture source")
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
	first := group.Record(0).Timestamp
	base, err := baseEnvelope(source, meta, first, events.CaptureScopeFiltered, true)
	if err != nil {
		return err
	}
	if err := r.admitNativeReplay(); err != nil {
		return err
	}
	restore := r.selectDomain(clockdomain.Replay)
	defer restore()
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
	r.advanceObservation(newest, true, &nativeObservation{progress: progress, progressKnown: progressKnown})
	env, err := r.envelope(source, meta, first, events.CaptureScopeFiltered, true)
	if err != nil {
		return err
	}
	for i := 0; i < group.Len(); i++ {
		record := group.Record(i)
		env.Timestamp = record.Timestamp
		evicted, err := r.connections.Observe(conntrack.Observation{
			ClockDomain: clockdomain.Replay, IdentityScope: identityScope, IdentityScopeKnown: true,
			TimestampKnown: true, RetentionTime: &r.watermark, Envelope: env, AnalysisScope: analysisScope,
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
