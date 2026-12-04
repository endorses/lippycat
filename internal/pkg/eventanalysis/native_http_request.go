package eventanalysis

import (
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
)

// ObserveSelectedNativeHTTPRequest projects one captured, authorized HTTP
// request. Raw application analysis still owns response framing and files.
func (r *Runtime) ObserveSelectedNativeHTTPRequest(source Source, request httpcapture.RequestCompletion) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if request.Metadata == nil || request.Metadata.IsServer || !request.Scope.Available() ||
		!request.CheckedEncapsulation.Available() {
		return fmt.Errorf("invalid captured HTTP request completion")
	}
	if err := validateCheckedEncapsulation(request.CheckedEncapsulation); err != nil {
		return err
	}
	source.ObservationScope = request.Scope
	source.CheckedEncapsulationScope = request.CheckedEncapsulation
	source.InterfaceName = request.Scope.InterfaceName()
	source.InterfaceIndex, _ = request.Scope.InterfaceIndex()
	source.InputFile = request.Scope.InputFile()
	source.CaptureEpoch = request.Scope.CaptureEpoch()
	source.ProducerSessionID = request.Scope.ProducerSessionID()
	if source.CaptureScope == "" {
		source.CaptureScope = events.CaptureScopeFull
	}
	domain := clockdomain.Live
	if request.Replay {
		domain = clockdomain.Replay
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	source.nativeLive = r.separateLiveRetention()
	transport := &data.PacketMetadata{SrcIp: request.Network.Src().String(), DstIp: request.Network.Dst().String(),
		SrcPort: uint32(flowPort(request.Transport.Src())), DstPort: uint32(flowPort(request.Transport.Dst())), Transport: "tcp"}
	// Replay parser callbacks can arrive ahead of previously selected raw
	// packets. They do not advance the replay domain's identity expiry.
	env, err := r.envelopeForObservation(source, transport, request.CaptureTime, source.CaptureScope, source.Partial, request.Replay)
	if err != nil {
		return err
	}
	if r.selectCompletedHTTP(env, request.Metadata) {
		r.emit(MapHTTP(env, protocolmeta.HTTPToProto(request.Metadata, r.cfg.IncludeHTTPHeaders), r.cfg.IncludeHTTPHeaders))
	}
	return nil
}
