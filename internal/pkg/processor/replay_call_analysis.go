//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"google.golang.org/protobuf/proto"
)

// A finite tap shares its bounded call owners with remote live inputs. Scope all
// keys in that composition, including live inputs, so raw Call-IDs cannot forge
// another capture's internal identity. Public packets retain their wire IDs.
func (p *Processor) rawCallScope(batch *source.PacketBatch) string {
	local, ok := p.packetSource.(*source.LocalSource)
	if !ok || !local.HasRepeatedOfflinePasses() {
		return ""
	}
	if batch.HistoricalReplay && batch.SourceID == local.SourceID() {
		return "replay/" + batch.CaptureEpoch
	}
	return "live"
}

func scopedCallPacket(packet *data.CapturedPacket, scope string) *data.CapturedPacket {
	if scope == "" || packet == nil || packet.Metadata == nil || packet.Metadata.Sip == nil || packet.Metadata.Sip.CallId == "" {
		return packet
	}
	// Only the analysis carrier is cloned; packet bytes remain immutable and are
	// still owned by the batch while synchronous analysis/output consumes them.
	result := &data.CapturedPacket{
		TimestampNs: packet.TimestampNs, Data: packet.Data,
		CaptureLength: packet.CaptureLength, OriginalLength: packet.OriginalLength,
		LinkType: packet.LinkType, InterfaceName: packet.InterfaceName,
		ObservationDomain: packet.ObservationDomain, ObservationDomainKnown: packet.ObservationDomainKnown,
		Metadata: proto.Clone(packet.Metadata).(*data.PacketMetadata),
	}
	result.Metadata.Sip.CallId = scopedCallKey(scope, packet.Metadata.Sip.CallId)
	return result
}

type replayCallObserver struct {
	p     *Processor
	local *source.LocalSource
}

func (o replayCallObserver) OnCallStarted(call callregistry.Call) {
	o.p.sessionOutputManager.OnCallStarted(call)
}
func (o replayCallObserver) OnCallEnded(call callregistry.Call, reason callregistry.EndReason) {
	call.CallID = scopedCallKey("replay/"+o.local.CurrentCaptureEpoch(), call.CallID)
	o.p.sessionOutputManager.OnCallEnded(call, reason)
}

type replayCallPortCleaner struct{ local *source.LocalSource }

func (c replayCallPortCleaner) CleanupCallPorts(key string) {
	scope, original, ok := splitScopedCallKey(key)
	// Old-pass timer finalization must never remove a reused current-pass tuple.
	if ok && scope == "replay/"+c.local.CurrentCaptureEpoch() {
		c.local.CleanupCallPorts(original)
	}
}
