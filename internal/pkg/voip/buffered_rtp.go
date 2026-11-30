package voip

import (
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/sipflow"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
)

// Buffered file RTP must retain the actual observation and call lifetime. Its
// physical backing is charged to the call buffer after the reader releases it.
type retainedFileRTPPacket struct {
	gopacket.Packet
	info       capture.PacketInfo
	resolution callregistry.MediaResolution
}

// Live RTP can arrive before signalling completes selection. StoreMatchedSelection
// publishes a new map for each observation, so a retained reference can never
// acquire a predicate added to the call later.
type retainedLiveRTPPacket struct {
	gopacket.Packet
	resolution callregistry.MediaResolution
	generation uint64
	proof      capturepolicy.FilterSelectionProof
}

func (p *retainedLiveRTPPacket) retentionCost() (sipflow.RetentionCost, error) {
	cost := sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(*p))}
	for _, key := range []string{p.resolution.CallID, p.resolution.CorrelationKey, p.resolution.PrivateCallKey} {
		if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(len(key))}); err != nil {
			return cost, err
		}
	}
	for id := range p.proof {
		if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(id)) + uint64(len(id)) + 32}); err != nil {
			return cost, err
		}
	}
	return cost, nil
}

func retainRTPPacketInfo(info capture.PacketInfo, resolution callregistry.MediaResolution) gopacket.Packet {
	if info.Provenance == nil {
		return info.Packet
	}
	return &retainedFileRTPPacket{
		Packet: info.Packet, resolution: resolution,
		info: capture.PacketInfo{
			Packet: info.Packet, LinkType: info.LinkType, Interface: info.Interface, Original: info.Original,
			Provenance: info.Provenance, SourcePath: info.SourcePath, SourceIndex: info.SourceIndex, SourceSequence: info.SourceSequence,
			SourceInterfaceID: info.SourceInterfaceID, ObservationTime: info.ObservationTime, ObservationTimeKnown: info.ObservationTimeKnown,
			ObservationScope: info.ObservationScope, NativeEncapsulationScope: info.NativeEncapsulationScope,
			SelectionRevalidationOpaque: info.SelectionRevalidationOpaque,
		},
	}
}

func bufferedRTPRetentionCost(info capture.PacketInfo, resolution callregistry.MediaResolution) (sipflow.RetentionCost, error) {
	cost, err := packetBufferCost(info.Packet)
	p := info.Provenance
	if err != nil || p == nil {
		return cost, err
	}
	if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(unsafe.Sizeof(retainedFileRTPPacket{}) + unsafe.Sizeof(*p))}); err != nil {
		return cost, err
	}
	for _, text := range []string{info.Interface, info.SourcePath, p.SourcePath, resolution.CallID, resolution.CorrelationKey, resolution.PrivateCallKey} {
		if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(len(text))}); err != nil {
			return cost, err
		}
	}
	for _, scopeBytes := range []int{info.ObservationScope.RetainedTextBytes(), info.NativeEncapsulationScope.RetainedTextBytes()} {
		if scopeBytes < 0 {
			return cost, sipretention.ErrTooLarge
		}
		if err := cost.Add(sipflow.RetentionCost{Metadata: uint64(scopeBytes)}); err != nil {
			return cost, err
		}
	}
	if p.ViewRecipe != nil {
		descriptor, step := uint64(unsafe.Sizeof(*p.ViewRecipe)), uint64(unsafe.Sizeof(packetview.Step{}))
		if uint64(cap(p.ViewRecipe.Steps)) > (math.MaxUint64-descriptor)/step {
			return cost, sipretention.ErrTooLarge
		}
		if err := cost.Add(sipflow.RetentionCost{Metadata: descriptor + uint64(cap(p.ViewRecipe.Steps))*step}); err != nil {
			return cost, err
		}
	}
	for _, items := range [][]any{p.OriginalCapture.AncillaryData, p.EffectiveCapture.AncillaryData} {
		payload, meta, ok := capture.RetainedAncillaryCosts(items[:cap(items)])
		if !ok {
			return cost, sipretention.ErrTooLarge
		}
		if err := cost.Add(sipflow.RetentionCost{Payload: payload, Metadata: meta}); err != nil {
			return cost, err
		}
	}
	if info.Original != nil && info.Original != capture.OriginalRecordForPacket(info.Packet) {
		size, ok := capture.RetainedOriginalRecordSize(info.Original)
		if !ok {
			return cost, sipretention.ErrTooLarge
		}
		payload := uint64(len(info.Original.Data()))
		if err := cost.Add(sipflow.RetentionCost{Payload: payload, Metadata: size - payload}); err != nil {
			return cost, err
		}
	}
	return cost, nil
}
