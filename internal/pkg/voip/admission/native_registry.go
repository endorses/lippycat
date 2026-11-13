package admission

import (
	"errors"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
)

// NativeCorrelationMode selects local registry codecs without changing remote
// media observations, signed contracts or the original SIP Call-ID.
type NativeCorrelationMode uint8

const (
	NativeCorrelationDisabled NativeCorrelationMode = iota
	NativeCorrelationHunter
	NativeCorrelationTap
)

type nativeRegistry struct {
	parent Registry
	mode   NativeCorrelationMode
}

func (r *nativeRegistry) key(raw, scope string) string {
	if scope == "" && r.mode == NativeCorrelationHunter {
		return raw
	}
	return voipprocessor.NativeCallKey(raw, scope)
}
func (r *nativeRegistry) endpoint(value, scope string) string {
	if scope == "" && r.mode == NativeCorrelationHunter {
		return value
	}
	if r.mode == NativeCorrelationHunter {
		return voipprocessor.NativeCallKey(value, scope)
	}
	return voipprocessor.NativeEndpointKey(value, scope)
}
func (r *nativeRegistry) endpointValue(value, scope string) (string, bool) {
	if scope == "" && r.mode == NativeCorrelationHunter {
		return value, true
	}
	kind := "endpoint"
	if r.mode == NativeCorrelationHunter {
		kind = "call"
	}
	return voipprocessor.NativeKeyValue(value, scope, kind)
}
func (r *nativeRegistry) call(call callregistry.Call) callregistry.Call {
	call.CallID = r.key(call.CallID, call.CorrelationKey)
	return call
}
func (r *nativeRegistry) observation(observation callregistry.EndpointObservation) (callregistry.EndpointObservation, bool) {
	original := observation.Call
	observation.Call = r.call(original)
	endpoints := make([]string, 0, len(observation.Endpoints))
	for _, value := range observation.Endpoints {
		raw, ok := r.endpointValue(value, original.CorrelationKey)
		if !ok {
			return callregistry.EndpointObservation{}, false
		}
		endpoints = append(endpoints, raw)
	}
	observation.Endpoints = endpoints
	return observation, true
}
func (r *nativeRegistry) Call(id string) (callregistry.Call, bool) {
	call, ok := r.parent.Call(id)
	if !ok {
		return call, false
	}
	return r.call(call), true
}
func (r *nativeRegistry) EndpointSnapshot(id string) (callregistry.EndpointObservation, bool) {
	snapshot, ok := r.parent.EndpointSnapshot(id)
	if !ok {
		return snapshot, false
	}
	return r.observation(snapshot)
}
func (r *nativeRegistry) TryAssociateEndpointForLifetime(id string, lifetime callregistry.Lifetime, endpoint string) bool {
	call, ok := r.parent.Call(id)
	return ok && call.Lifetime == lifetime && r.parent.TryAssociateEndpointForLifetime(id, lifetime, r.endpoint(endpoint, call.CorrelationKey))
}
func (r *nativeRegistry) TryDissociateEndpointsForLifetime(id string, lifetime callregistry.Lifetime, endpoints []string) bool {
	call, ok := r.parent.Call(id)
	if !ok || call.Lifetime != lifetime {
		return false
	}
	private := make([]string, len(endpoints))
	for i, value := range endpoints {
		private[i] = r.endpoint(value, call.CorrelationKey)
	}
	return r.parent.TryDissociateEndpointsForLifetime(id, lifetime, private)
}
func (r *nativeRegistry) AddObserver(observer callregistry.LifecycleObserver) {
	r.parent.AddObserver(nativeLifecycleObserver{r, observer})
}
func (r *nativeRegistry) AddEndpointObserver(observer callregistry.EndpointObserver) {
	r.parent.AddEndpointObserver(nativeEndpointObserver{r, observer})
}
func (r *nativeRegistry) WithEndpointSnapshots(ids []string, consume func([]callregistry.EndpointObservation) error) error {
	owner, ok := r.parent.(interface {
		WithEndpointSnapshots([]string, func([]callregistry.EndpointObservation) error) error
	})
	if !ok {
		return errors.New("native registry cannot confirm atomic admission snapshot")
	}
	return owner.WithEndpointSnapshots(ids, func(observations []callregistry.EndpointObservation) error {
		projected := make([]callregistry.EndpointObservation, len(observations))
		for i, observation := range observations {
			var valid bool
			projected[i], valid = r.observation(observation)
			if !valid {
				return errors.New("native endpoint namespace differs from call owner")
			}
		}
		return consume(projected)
	})
}

type nativeLifecycleObserver struct {
	registry *nativeRegistry
	observer callregistry.LifecycleObserver
}

func (o nativeLifecycleObserver) OnCallStarted(call callregistry.Call) {
	o.observer.OnCallStarted(o.registry.call(call))
}
func (o nativeLifecycleObserver) OnCallEnded(call callregistry.Call, reason callregistry.EndReason) {
	o.observer.OnCallEnded(o.registry.call(call), reason)
}
func (o nativeLifecycleObserver) OnCallCompleting(call callregistry.Call) {
	if observer, ok := o.observer.(callregistry.CompletingObserver); ok {
		observer.OnCallCompleting(o.registry.call(call))
	}
}

type nativeEndpointObserver struct {
	registry *nativeRegistry
	observer callregistry.EndpointObserver
}

func (o nativeEndpointObserver) OnEndpointsChanged(observation callregistry.EndpointObservation) {
	projected, ok := o.registry.observation(observation)
	if !ok {
		projected = callregistry.EndpointObservation{Call: o.registry.call(observation.Call), Revision: observation.Revision, Endpoints: []string{":invalid-native-namespace"}}
	}
	o.observer.OnEndpointsChanged(projected)
}
func (b *Bridge) nativeResult(result pipeline.SIPResult) (pipeline.SIPResult, error) {
	if b.cfg.NativeCorrelation == NativeCorrelationDisabled {
		return result, nil
	}
	key, err := captureadapter.LiveCorrelationKey(result.Packet)
	if err != nil {
		return result, err
	}
	registry := b.cfg.Registry.(*nativeRegistry)
	result.CallID = registry.key(result.CallID, key)
	return result, nil
}

// RecordAttributedMediaScope preserves the immutable local call owner.
func (b *Bridge) RecordAttributedMediaScope(raw, scope string, lifetime callregistry.Lifetime) {
	if registry, ok := b.cfg.Registry.(*nativeRegistry); ok {
		raw = registry.key(raw, scope)
	} else if scope != "" {
		return
	}
	b.RecordAttributedMedia(raw, lifetime)
}

// RecordAttributedPacketScope preserves the immutable local call owner.
func (b *Bridge) RecordAttributedPacketScope(raw, scope string, lifetime callregistry.Lifetime, frame []byte) {
	if registry, ok := b.cfg.Registry.(*nativeRegistry); ok {
		raw = registry.key(raw, scope)
	} else if scope != "" {
		return
	}
	b.RecordAttributedPacket(raw, lifetime, frame)
}

func (b *Bridge) ownerLabel(key string) string {
	if registry, ok := b.cfg.Registry.(*nativeRegistry); ok {
		if call, exists := registry.parent.Call(key); exists {
			return call.CallID
		}
	}
	return key
}
