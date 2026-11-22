package email

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
)

const mailAssemblyNamespacePrefix = "mail-reader-stream-v1:"
const mailAssemblyNamespaceBytes = uint64(len(mailAssemblyNamespacePrefix) + sha256.Size*2)

// Contexts contain no packets, original records, source text or ancillary data.
// A session owns its canonical digest; page retention charges each saved scalar
// context once, independently of how many pages retain it.
const mailAssemblyContextBytes = uint64(unsafe.Sizeof(mailAssemblyContext{}))

type mailAssemblyContext struct {
	captureInfo                  gopacket.CaptureInfo
	namespace                    string
	physical, observed           time.Time
	physicalKnown, observedKnown bool
	pageSession                  *mailReaderSession // protected by the reader owner's mutex
	pageCount                    int
}

func (c *mailAssemblyContext) GetCaptureInfo() gopacket.CaptureInfo { return c.captureInfo }
func (c *mailAssemblyContext) ReassemblyNamespace() string          { return c.namespace }
func (c *mailAssemblyContext) OriginalCaptureTimestamp() (time.Time, bool) {
	return c.physical, c.physicalKnown
}
func (c *mailAssemblyContext) ReassemblyObservationTime() (time.Time, bool) {
	return c.observed, c.observedKnown
}

// newMailAssemblyContext refuses unavailable replay progress rather than aging
// bytes at a fabricated wall/Go-zero time. The caller still owns independent raw
// output. All accepted context backing is fixed-size and has no borrowed packet.
func newMailAssemblyContext(env *pipeline.PacketEnvelope, liveNow ...time.Time) (*mailAssemblyContext, bool) {
	if env == nil {
		return nil, false
	}
	packet := env.Packet()
	if packet == nil || packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return nil, false
	}
	source := env.Source
	if source.Kind == pipeline.SourcePCAPReplay && !source.ObservationTimeKnown {
		return nil, false
	}
	scope := source.ObservationScope
	stamp := capture.PacketObservationScope(packet)
	if scope.Available() && stamp.Available() && scope != stamp {
		return nil, false
	}
	if !scope.Available() {
		scope = stamp
	}
	for _, pair := range [][2]string{{scope.NodeID(), source.NodeID}, {scope.ProducerSessionID(), source.ProducerSessionID}, {scope.CaptureEpoch(), source.CaptureEpoch}, {scope.InputFile(), source.InputFile}, {scope.InterfaceName(), source.InterfaceName}} {
		if pair[0] != "" && pair[1] != "" && pair[0] != pair[1] {
			return nil, false
		}
	}
	prefix, known := capture.PacketEncapsulationScope(packet)
	if !known {
		return nil, false
	}
	if source.NativeEncapsulationScope.Available() {
		if captureadapter.ValidateNativeEncapsulationScope(source.NativeEncapsulationScope) != nil || source.NativeEncapsulationScope != prefix {
			return nil, false
		}
	}
	policy := source.CapturePolicyGeneration
	stampedPolicy := capture.CapturePolicyGeneration(packet)
	if policy != 0 && stampedPolicy != 0 && policy != stampedPolicy {
		return nil, false
	}
	if policy == 0 {
		policy = stampedPolicy
	}
	// Stream namespace facts remain directional-independent; TCP tuple matching
	// remains owned by the native assembler. Keep source fields as supplied instead
	// of promoting unavailable file/source identity from a current transport.
	hash := sha256.New()
	for _, value := range []string{scope.LocalKey(), prefix.LocalKey(), source.NodeID, source.ProducerSessionID, source.CaptureEpoch, source.InterfaceName, source.InputFile} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		hash.Write(size[:])
		hash.Write([]byte(value))
	}
	var numeric [22]byte
	numeric[0] = byte(source.Kind)
	binary.BigEndian.PutUint64(numeric[1:9], policy)
	binary.BigEndian.PutUint32(numeric[9:13], source.ArgumentIndex)
	binary.BigEndian.PutUint32(numeric[13:17], source.InterfaceIndex)
	// Explicit observation domain is additional isolation, not permission to erase
	// the physical interface identity used by this byte stream.
	binary.BigEndian.PutUint32(numeric[17:21], source.ObservationDomain)
	if source.ObservationDomainKnown {
		numeric[21] = 1
	}
	hash.Write(numeric[:])
	ci := packet.Metadata().CaptureInfo
	ci.AncillaryData = nil
	physical, physicalKnown := env.CaptureTime, !env.CaptureTime.IsZero()
	if source.Kind == pipeline.SourcePCAPReplay {
		physicalKnown = true
	}
	if original := env.Original; original != nil {
		physical = original.CaptureInfo().Timestamp
	}
	if provenance := source.PacketProvenance; provenance != nil {
		physical = provenance.OriginalCapture.Timestamp
		physicalKnown = !provenance.Context.TimestampMissing
	}
	observed, observedKnown := source.ObservationTime, source.ObservationTimeKnown
	if !observedKnown {
		observed = time.Now()
		if len(liveNow) > 0 {
			observed = liveNow[0]
		}
		observedKnown = true
	}
	ci.Timestamp = observed
	return &mailAssemblyContext{captureInfo: ci, namespace: mailAssemblyNamespacePrefix + hex.EncodeToString(hash.Sum(nil)), physical: physical, physicalKnown: physicalKnown, observed: observed, observedKnown: observedKnown}, true
}

// mailAssemblyClock belongs to one ordered capture pass. Older ordered readers
// preserve physical provenance but do not supply an observation high-water.
// Recover that clock only from known local replay facts, never from wall time.
type mailAssemblyClock struct {
	high  time.Time
	known bool
}

func (c *mailAssemblyClock) Observe(env *pipeline.PacketEnvelope) {
	if env == nil || env.Source.Kind != pipeline.SourcePCAPReplay {
		return
	}
	at, known := env.Source.ObservationTime, env.Source.ObservationTimeKnown
	if !known {
		if provenance := env.Source.PacketProvenance; provenance != nil && !provenance.Context.TimestampMissing {
			at, known = provenance.OriginalCapture.Timestamp, true
		}
	}
	if known && (!c.known || at.After(c.high)) {
		c.high, c.known = at, true
	}
	if c.known {
		env.Source.ObservationTime, env.Source.ObservationTimeKnown = c.high, true
	}
}
