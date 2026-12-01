package voip

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket/layers"
)

// HunterCallKey separates private ownership from the original SIP Call-ID.
// Callers without a scope retain their established identity.
func HunterCallKey(rawID, scope string) string {
	if scope == "" {
		return rawID
	}
	return voipprocessor.NativeCallKey(rawID, scope)
}
func HunterCorrelationKey(source pipeline.SourceProvenance) (string, error) {
	if source.Kind == pipeline.SourcePCAPReplay {
		facts := source.ObservationScope.Facts()
		if facts.InputFile == "" {
			facts.InputFile = source.InputFile
		}
		scope, err := observationscope.New(facts)
		if err != nil {
			return "", err
		}
		if scope.InputFile() != "" && source.InputFile != "" && scope.InputFile() != source.InputFile {
			return "", fmt.Errorf("hunter file path differs from physical scope")
		}
		if provenance := source.PacketProvenance; provenance != nil {
			if scope.InputFile() != "" && provenance.SourcePath != "" && scope.InputFile() != provenance.SourcePath {
				return "", fmt.Errorf("hunter file provenance path differs from scope")
			}
			if argument, known := scope.FileArgumentIndex(); known && argument != provenance.SourceIndex {
				return "", fmt.Errorf("hunter file argument differs from scope")
			}
			if provenance.Context.Format == offline.CaptureFormatPCAPNG {
				if section, known := scope.FileSectionID(); known && section != provenance.Context.SectionID {
					return "", fmt.Errorf("hunter file section differs from scope")
				}
				if iface, known := scope.FileInterfaceID(); known && iface != provenance.Context.InterfaceID {
					return "", fmt.Errorf("hunter file interface differs from scope")
				}
			}
		}
	}
	key, err := voipprocessor.NativeCorrelationKey(&pipeline.PacketEnvelope{Source: source})
	// Legacy file callers without a checked path retain the physical key,
	// which cannot collide with any key that has checked encapsulation.
	if err != nil || source.Kind != pipeline.SourcePCAPReplay || !source.NativeEncapsulationScope.Available() {
		return key, err
	}
	if err := captureadapter.ValidateNativeEncapsulationScope(source.NativeEncapsulationScope); err != nil {
		return "", fmt.Errorf("hunter file encapsulation: %w", err)
	}
	// The physical key omits the packet's IP version so an SDP endpoint can
	// associate media from another family. Bind the checked path only in the
	// hunter's private selection and endpoint keys.
	local := binary.BigEndian.AppendUint32([]byte("hunter-file-correlation-v1\x00"), uint32(len(key)))
	local = append(local, key...)
	local = append(local, source.NativeEncapsulationScope.LocalKey()...)
	return string(local), nil
}
func HunterPacketCorrelationKey(info capture.PacketInfo) (string, error) {
	kind := pipeline.SourceLiveCapture
	if capture.ExpiryClockDomain(info) == clockdomain.Replay {
		kind = pipeline.SourcePCAPReplay
	}
	return HunterCorrelationKey(captureadapter.FromPacketInfo(info, kind).Source)
}
func hunterSISelectionKey(result pipeline.SIPResult) (string, error) {
	if result.Packet == nil {
		return result.CallID, nil
	}
	scope, err := HunterCorrelationKey(result.Packet.Source)
	return HunterCallKey(result.CallID, scope), err
}
func (c *CallInfo) identityKey() string {
	if c.PrivateCallKey != "" {
		return c.PrivateCallKey
	}
	return c.CallID
}
func (ct *CallTracker) GetOrCreateCallScopedAt(rawID, scope string, link layers.LinkType, at time.Time) *CallInfo {
	call, err := ct.GetOrCreateCallScopedCheckedAt(rawID, scope, link, at)
	if err != nil {
		ct.reportSIPRetentionError(err)
	}
	return call
}
func (ct *CallTracker) IsCallActiveScoped(rawID, scope string) bool {
	return ct.IsCallActive(HunterCallKey(rawID, scope))
}
func (ct *CallTracker) GetCallScoped(rawID, scope string) (*CallInfo, error) {
	return ct.GetCall(HunterCallKey(rawID, scope))
}

func hunterEndpointKey(endpoint, scope string) string {
	if endpoint == "" || scope == "" {
		return endpoint
	}
	return voipprocessor.NativeCallKey(endpoint, scope)
}
func mediaResolutionKey(r callregistry.MediaResolution) string {
	if r.PrivateCallKey != "" {
		return r.PrivateCallKey
	}
	return r.CallID
}
func (bm *BufferManager) extractScopedSDPEndpoints(body, scope string) []string {
	endpoints := bm.extractSDPEndpoints(body)
	if scope != "" {
		for i, endpoint := range endpoints {
			endpoints[i] = hunterEndpointKey(endpoint, scope)
		}
	}
	return endpoints
}

func hunterEndpointCapacityCost(scope string, limit int) (uint64, error) {
	if scope == "" {
		return 0, nil
	}
	// Empty endpoints are intentionally not encoded; an exemplar measures the
	// closed namespace overhead, then reserves fixed endpoint/index backing.
	per := uint64(len(hunterEndpointKey("x", scope))-1) + 128
	if limit < 0 || uint64(limit) > ^uint64(0)/per {
		return 0, sipretention.ErrTooLarge
	}
	return uint64(limit) * per, nil
}
