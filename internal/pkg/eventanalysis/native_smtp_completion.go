package eventanalysis

import (
	"fmt"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/events"
)

// ObserveSelectedNativeSMTP projects one admitted DATA completion through the
// same SMTP event and file gates as local packet analysis.
func (r *Runtime) ObserveSelectedNativeSMTP(source Source, completion email.SMTPCompletion) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	m := completion.Metadata
	if r.cfg.SMTP == nil || m == nil || m.Protocol != "SMTP" || m.IsServer || m.Command != "DATA_COMPLETE" ||
		!completion.Scope.Available() || !completion.CheckedEncapsulation.Available() {
		return fmt.Errorf("invalid captured SMTP completion")
	}
	if err := validateCheckedEncapsulation(completion.CheckedEncapsulation); err != nil {
		return err
	}
	if !r.smtpServerPort(flowPort(completion.Transport.Dst())) || r.smtpServerPort(flowPort(completion.Transport.Src())) {
		return fmt.Errorf("ambiguous captured SMTP roles")
	}
	source.ObservationScope, source.CheckedEncapsulationScope = completion.Scope, completion.CheckedEncapsulation
	source.InterfaceName, source.InputFile = completion.Scope.InterfaceName(), completion.Scope.InputFile()
	source.InterfaceIndex, _ = completion.Scope.InterfaceIndex()
	source.CaptureEpoch, source.ProducerSessionID = completion.Scope.CaptureEpoch(), completion.Scope.ProducerSessionID()
	domain := clockdomain.Live
	if completion.Replay {
		domain = clockdomain.Replay
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	source.nativeLive = r.separateLiveRetention()
	const fixed = uint64(unsafe.Sizeof(data.EmailMetadata{})) + uint64(unsafe.Sizeof(data.PacketMetadata{})) + uint64(unsafe.Sizeof(events.SMTPEvent{}))
	// The native owner keeps strings and recipient backing charged during the
	// handoff. The canonical event makes one additional recipient slice.
	cost := fixed + uint64(len(m.RcptTo))*uint64(unsafe.Sizeof(""))
	if !r.reassemblyRetention.reserve(cost, "metadata") {
		return nil
	}
	defer r.reassemblyRetention.release(cost)
	meta := &data.PacketMetadata{SrcIp: completion.Network.Src().String(), DstIp: completion.Network.Dst().String(),
		SrcPort: uint32(flowPort(completion.Transport.Src())), DstPort: uint32(flowPort(completion.Transport.Dst())), Transport: "tcp",
		Email: &data.EmailMetadata{MailFrom: m.MailFrom, RcptTo: m.RcptTo, Subject: m.Subject, MessageId: m.MessageID, ContentType: m.ContentType,
			BodyPreview: m.BodyPreview, BodyTruncated: m.BodyTruncated}}
	env, err := r.envelope(source, meta, completion.CaptureTime, source.CaptureScope, source.Partial)
	if err != nil {
		return err
	}
	completed := *m
	completed.Command = "" // Canonical output selection uses completed fields rather than SMTP command observations.
	r.emitNativeMetadata(protocolRetentionDomain(domain, source.nativeLive), env, meta, nil, nil, false, &completed)
	return nil
}
