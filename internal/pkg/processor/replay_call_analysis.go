//go:build processor || tap || all

package processor

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// A finite tap shares its bounded call owners with remote live inputs. Scope all
// keys in that composition, including live inputs, so raw Call-IDs cannot forge
// another capture's internal identity. Public packets retain their wire IDs.
func (p *Processor) rawCallScope(batch *source.PacketBatch) string {
	if batch.CallAnalysisOwner != "" {
		return batch.CallAnalysisOwner
	}
	if p.preparedCallScopes.Load() {
		return "live"
	}
	local, ok := p.packetSource.(*source.LocalSource)
	if !ok || !local.HasRepeatedOfflinePasses() {
		return ""
	}
	if batch.HistoricalReplay && batch.SourceID == local.SourceID() {
		return "replay/" + batch.CaptureEpoch
	}
	return "live"
}

func (p *Processor) callPacketScope(batch *source.PacketBatch, index int) (string, string, error) {
	parent := p.rawCallScope(batch)
	if batch.CallAnalysisOwner != "" {
		if batch.Envelopes[index].Source.PacketProvenance == nil {
			return "live", "", nil
		}
		child, err := fileCallScope(parent, batch.Envelopes[index].Source.ObservationScope)
		return child, parent, err
	}
	if strings.HasPrefix(parent, "replay/") {
		return parent, parent, nil
	}
	return parent, "", nil
}

func (p *Processor) prepareCallPacketScopes(batch *source.PacketBatch) ([]string, []string, error) {
	namespaces, owners := make([]string, len(batch.Envelopes)), make([]string, len(batch.Envelopes))
	for i := range batch.Envelopes {
		var err error
		namespaces[i], owners[i], err = p.callPacketScope(batch, i)
		if err != nil {
			return nil, nil, fmt.Errorf("file call namespace %d: %w", i, err)
		}
		if owners[i] != "" {
			if p.callAggregator != nil && !p.callAggregator.BeginCaptureAnalysis(owners[i]) {
				return nil, nil, fmt.Errorf("file call clock %d has no capacity", i)
			}
			if p.callCorrelator != nil {
				p.callCorrelator.BeginCaptureAnalysis(owners[i])
			}
		}
	}
	return namespaces, owners, nil
}

func scopedCallPacket(packet *data.CapturedPacket, scope string) *data.CapturedPacket {
	if scope == "" || packet == nil || packet.Metadata == nil || packet.Metadata.Sip == nil || packet.Metadata.Sip.CallId == "" {
		return packet
	}
	// Borrow every immutable batch-owned field, including future protobuf fields,
	// without copying generated synchronization state or cloning raw payloads.
	// Only metadata is owned here because analysis changes its SIP call key.
	result := &data.CapturedPacket{}
	input, output := packet.ProtoReflect(), result.ProtoReflect()
	input.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		output.Set(field, value)
		return true
	})
	output.SetUnknown(input.GetUnknown())
	result.Metadata = proto.Clone(packet.Metadata).(*data.PacketMetadata)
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
