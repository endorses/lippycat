package capture

import (
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	pcaputil "github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// LiveTCPOriginalObservation identifies an unchanged physical TCP record. It
// carries the receive-time publication, independently of parser policy stamps.
type LiveTCPOriginalObservation struct {
	CaptureEpoch     string
	HandleIndex      uint32
	PhysicalOrdinal  uint64
	PolicyGeneration uint64
	Timestamp        time.Time
}

type liveTCPOriginalStamp struct{ observation LiveTCPOriginalObservation }

func (s liveTCPOriginalStamp) retainedBytes() uint64 {
	return uint64(unsafe.Sizeof(s)) + uint64(len(s.observation.CaptureEpoch))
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
