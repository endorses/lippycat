package capture

import (
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	pcaputil "github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// LiveTCPOriginalObservation identifies a physical TCP record or its
// completing IP fragment. Its receive-time publication is independent of
// parser policy stamps.
type LiveTCPOriginalObservation struct {
	CaptureEpoch     string
	HandleIndex      uint32
	PhysicalOrdinal  uint64
	PolicyGeneration uint64
	Timestamp        time.Time
}

type liveTCPOriginalStamp struct{ observation LiveTCPOriginalObservation }

// The stamp owns the packed observations and binds them to the eligible
// native TCP capture publication.
type liveFragmentTCPOriginalStamp struct {
	observation LiveTCPOriginalObservation
	group       *packetview.FragmentOriginals
}

func (s liveTCPOriginalStamp) retainedBytes() uint64 {
	return uint64(unsafe.Sizeof(s)) + uint64(len(s.observation.CaptureEpoch))
}

func (s liveFragmentTCPOriginalStamp) retainedBytes() uint64 {
	return uint64(unsafe.Sizeof(s)) + uint64(len(s.observation.CaptureEpoch)) + s.group.RetainedBytes()
}

// LiveTCPOriginalObservationForPacket reads capture-owned physical identity.
func LiveTCPOriginalObservationForPacket(packet gopacket.Packet) (LiveTCPOriginalObservation, bool) {
	if packet != nil && packet.Metadata() != nil {
		for _, item := range packet.Metadata().AncillaryData {
			if stamp, ok := item.(liveTCPOriginalStamp); ok {
				return stamp.observation, true
			}
		}
	}
	return LiveTCPOriginalObservation{}, false
}

// LiveFragmentTCPOriginalObservationForPacket reads capture-owned completion
// facts for the exact packed group eligible for native live tap output.
func LiveFragmentTCPOriginalObservationForPacket(packet gopacket.Packet, group *packetview.FragmentOriginals) (LiveTCPOriginalObservation, bool) {
	if group != nil && packet != nil && packet.Metadata() != nil {
		for _, item := range packet.Metadata().AncillaryData {
			if stamp, ok := item.(liveFragmentTCPOriginalStamp); ok && stamp.group == group {
				return stamp.observation, true
			}
		}
	}
	return LiveTCPOriginalObservation{}, false
}

func (options CaptureOptions) retainsLiveTCPOriginals() bool {
	return options.RetainLiveTCPOriginals && options.PhysicalPolicyGeneration != nil &&
		(options.liveTCPOriginalsReady == nil || *options.liveTCPOriginalsReady)
}

func supportsLiveTCPOriginals(sources []captureCompilerSource, scopes []observationscope.Scope) bool {
	if len(sources) == 0 || len(sources) != len(scopes) {
		return false
	}
	for _, source := range sources {
		if source.link != layers.LinkTypeEthernet || !source.canOpenKernel || source.offline || source.handle == nil || source.handle.IsOffline() ||
			uint64(source.index) >= uint64(len(scopes)) || scopes[source.index].CaptureEpoch() == "" || scopes[source.index].InterfaceName() == "" {
			return false
		}
	}
	return true
}

func liveTCPOriginalTimestamp(packet gopacket.Packet) time.Time {
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok || len(tcp.Payload) == 0 {
		return time.Time{}
	}
	metadata := packet.Metadata()
	ci := metadata.CaptureInfo
	if ci.Timestamp.IsZero() || metadata.Truncated || ci.CaptureLength != ci.Length ||
		pcaputil.ValidateCaptureInfo(ci, packet.Data(), constants.DefaultPCAPSnapLen) != nil {
		return time.Time{}
	}
	return ci.Timestamp
}

func (r *livePhysicalReader) stampTCPOriginal(packet gopacket.Packet, original *OriginalRecord, scope observationscope.Scope) {
	if r.generation == 0 || r.tcpTimestamp.IsZero() || original == nil || scope.CaptureEpoch() == "" || scope.InterfaceName() == "" || scope.InputFile() != "" {
		return
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok || len(tcp.Payload) == 0 || packet.Metadata().Truncated || packet.ErrorLayer() != nil || len(original.Recipe().Steps) != 0 {
		return
	}
	ci := original.CaptureInfo()
	if original.LinkType() != layers.LinkTypeEthernet || ci.CaptureLength != len(original.Data()) || ci.CaptureLength != ci.Length ||
		!ci.Timestamp.Equal(r.tcpTimestamp) || !packet.Metadata().Timestamp.Equal(ci.Timestamp) || r.generation != r.current() {
		return
	}
	packet.Metadata().AncillaryData = append(packet.Metadata().AncillaryData, liveTCPOriginalStamp{LiveTCPOriginalObservation{
		CaptureEpoch: scope.CaptureEpoch(), HandleIndex: r.handleIndex, PhysicalOrdinal: r.ordinal - 1,
		PolicyGeneration: r.generation, Timestamp: ci.Timestamp.UTC(),
	}})
}

func (r *livePhysicalReader) stampFragmentTCPOriginal(packet gopacket.Packet, group *packetview.FragmentOriginals, scope observationscope.Scope) bool {
	if !r.retainTCP || r.link != layers.LinkTypeEthernet || r.generation == 0 || r.ordinal == 0 ||
		group.Len() == 0 || group.PhysicalPolicyGeneration() != r.generation || scope.CaptureEpoch() == "" ||
		scope.InterfaceName() == "" || scope.InputFile() != "" || HasPacketEncapsulationStamp(packet) {
		return false
	}
	if handle, known := group.LiveCaptureHandle(); !known || handle != r.handleIndex {
		return false
	}
	raw, link, ci, ordinal, known := group.Record(group.Len() - 1)
	at := liveTCPOriginalTimestamp(packet)
	if !known || link != layers.LinkTypeEthernet || ordinal != r.ordinal-1 || at.IsZero() ||
		!at.Equal(ci.Timestamp) || packet.Metadata().InterfaceIndex != ci.InterfaceIndex ||
		ci.CaptureLength != ci.Length || pcaputil.ValidateCaptureInfo(ci, raw, constants.DefaultPCAPSnapLen) != nil ||
		packet.ErrorLayer() != nil || r.generation != r.current() {
		return false
	}
	packet.Metadata().AncillaryData = append(packet.Metadata().AncillaryData, liveFragmentTCPOriginalStamp{
		observation: LiveTCPOriginalObservation{
			CaptureEpoch: scope.CaptureEpoch(), HandleIndex: r.handleIndex, PhysicalOrdinal: ordinal,
			PolicyGeneration: r.generation, Timestamp: ci.Timestamp.UTC(),
		},
		group: group,
	})
	return true
}
