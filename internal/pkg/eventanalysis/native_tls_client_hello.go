package eventanalysis

import (
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/tls"
)

// ObserveSelectedNativeTLSClientHello uses the dedicated TLS profile and its
// existing counter owner for one admitted native hello.
func (r *Runtime) ObserveSelectedNativeTLSClientHello(source Source, completion tls.ClientHelloCompletion) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	m := completion.Metadata
	if r.cfg.TLS == nil || m == nil || m.HandshakeType != "ClientHello" || m.IsServer || !m.ClientHelloObserved ||
		!completion.Scope.Available() || !completion.CheckedEncapsulation.Available() {
		return fmt.Errorf("invalid captured TLS ClientHello")
	}
	if err := validateCheckedEncapsulation(completion.CheckedEncapsulation); err != nil {
		return err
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
	cost, ok := tlsProjectionBytes(m)
	if !ok || !r.reassemblyRetention.reserve(cost, "metadata") {
		return nil
	}
	defer r.reassemblyRetention.release(cost)
	meta := &data.PacketMetadata{SrcIp: completion.Network.Src().String(), DstIp: completion.Network.Dst().String(),
		SrcPort: uint32(flowPort(completion.Transport.Src())), DstPort: uint32(flowPort(completion.Transport.Dst())),
		Transport: "tcp", Tls: protocolmeta.TLSToProto(m)}
	env, err := r.envelope(source, meta, completion.CaptureTime, source.CaptureScope, source.Partial)
	if err != nil {
		return err
	}
	r.emitNativeMetadata(protocolRetentionDomain(domain, source.nativeLive), env, meta, nil, nil, true, nil)
	return nil
}
