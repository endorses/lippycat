package voip

import (
	"errors"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
)

func isSIPRetentionError(err error) bool {
	return errors.Is(err, sipretention.ErrPayloadFull) || errors.Is(err, sipretention.ErrMetadataFull) || errors.Is(err, sipretention.ErrTooLarge) || errors.Is(err, sipretention.ErrClosed)
}

func (s *bufferedSIPStream) reserveSGChunk(sg reassembly.ScatterGather, available int) (*sipretention.Lease, error) {
	metadata := uint64(unsafe.Sizeof(sipChunkOwnership{}))
	payload := uint64(max(available, 0))
	valid := available >= 0
	sourced := false
	if available > 0 {
		for _, item := range sg.CaptureInfo(0).AncillaryData {
			if source, ok := item.(pipeline.SourceProvenance); ok && source.Kind != pipeline.SourceUnknown {
				sourced = true
				break
			}
		}
	}
	if !sourced {
		if !valid {
			return nil, sipretention.ErrTooLarge
		}
		return s.factory.retentionOwner().TryReserve(uint64(available), metadata)
	}
	reassembly.ForEachCaptureInfo(sg, func(_ int, ci gopacket.CaptureInfo) {
		cost := uint64(unsafe.Sizeof(streamCaptureSpan{}))
		for _, item := range ci.AncillaryData {
			if source, ok := item.(pipeline.SourceProvenance); ok {
				p, n, ok := sipContextCosts(source)
				if !ok || n > math.MaxUint64-cost || p > math.MaxUint64-payload {
					valid = false
					return
				}
				cost += n
				payload += p
			}
		}
		if cost > math.MaxUint64-metadata {
			valid = false
			return
		}
		metadata += cost
	})
	if !valid {
		return nil, sipretention.ErrTooLarge
	}
	return s.factory.retentionOwner().TryReserve(payload, metadata)
}

func (f *sipStreamFactory) recordRetentionError(err error) {
	if f != nil && f.config != nil && f.config.OnSIPRetentionError != nil {
		f.config.OnSIPRetentionError(err)
	}
}

func (s *bufferedSIPStream) recordRetentionError(err error) {
	root := s.connection()
	root.fenceIntegrity()
	for _, half := range []*bufferedSIPStream{root, root.reverse} {
		if half != nil && half.cancel != nil {
			half.cancel()
		}
	}
	s.factory.recordRetentionError(err)
}

func (f *sipStreamFactory) retentionOwner() *sipretention.Owner {
	if f == nil || f.config == nil {
		return nil
	}
	return f.config.SIPRetention
}

func (f *sipStreamFactory) PageRetention() reassembly.PageRetention {
	if f.retentionOwner() == nil {
		return nil
	}
	return sipPageRetention{owner: f.retentionOwner(), onError: f.recordRetentionError}
}

type sipPageRetention struct {
	owner   *sipretention.Owner
	onError func(error)
}

func sipContextBytes(source pipeline.SourceProvenance) uint64 {
	p, m, ok := sipContextCosts(source)
	if !ok || p > math.MaxUint64-m {
		return math.MaxUint64
	}
	return p + m
}

func sipContextCosts(source pipeline.SourceProvenance) (uint64, uint64, bool) {
	payload := uint64(0)
	total := uint64(unsafe.Sizeof(source))
	for _, n := range []int{len(source.NodeID), len(source.ProducerSessionID), len(source.InterfaceName), len(source.InputFile), len(source.CaptureEpoch), source.ObservationScope.RetainedTextBytes(), source.NativeEncapsulationScope.RetainedTextBytes()} {
		if n < 0 || uint64(n) > math.MaxUint64-total {
			return 0, 0, false
		}
		total += uint64(n)
	}
	if provenance := source.PacketProvenance; provenance != nil {
		n := uint64(unsafe.Sizeof(*provenance)) + uint64(len(provenance.SourcePath))
		if n > math.MaxUint64-total {
			return 0, 0, false
		}
		total += n
		if recipe := provenance.ViewRecipe; recipe != nil {
			size := uint64(unsafe.Sizeof(recipe.Steps[0]))
			if total > math.MaxUint64-uint64(unsafe.Sizeof(*recipe)) || uint64(cap(recipe.Steps)) > (math.MaxUint64-total-uint64(unsafe.Sizeof(*recipe)))/size {
				return 0, 0, false
			}
			total += uint64(unsafe.Sizeof(*recipe)) + uint64(cap(recipe.Steps))*size
		}
		for _, ci := range []gopacket.CaptureInfo{provenance.OriginalCapture, provenance.EffectiveCapture} {
			p, n, ok := capture.RetainedAncillaryCosts(ci.AncillaryData[:cap(ci.AncillaryData)])
			if !ok || n > math.MaxUint64-total || p > math.MaxUint64-payload {
				return 0, 0, false
			}
			total += n
			payload += p
		}
	}
	return payload, total, true
}

func pageSIPCosts(count int, context reassembly.AssemblerContext) (uint64, uint64, bool) {
	bytes := reassembly.PageRetentionBytes(count)
	if bytes < 0 {
		return 0, 0, false
	}
	// Native page descriptors and context both remain retained until page release.
	payload := reassembly.PagePayloadBytes(count)
	if payload < 0 {
		return 0, 0, false
	}
	contextBytes := uint64(0)
	contextPayload := uint64(0)
	if context != nil {
		info := context.GetCaptureInfo()
		contextBytes = uint64(unsafe.Sizeof(info)) + uint64(cap(info.AncillaryData))*uint64(unsafe.Sizeof(any(nil)))
		if scoped, ok := context.(reassembly.StreamNamespaceProvider); ok {
			namespaceBytes := uint64(unsafe.Sizeof("")) + uint64(len(scoped.ReassemblyNamespace()))
			if namespaceBytes > math.MaxUint64-contextBytes {
				return 0, 0, false
			}
			contextBytes += namespaceBytes
		}
		for _, value := range info.AncillaryData[:cap(info.AncillaryData)] {
			if _, original := value.(*tcpOriginalMarker); original {
				// The frame owns its budget claim independently. Count its
				// reference in the ancillary array, but never its backing twice.
				continue
			}
			var p, n uint64
			if source, ok := value.(pipeline.SourceProvenance); ok {
				p, n, ok = sipContextCosts(source)
				if !ok {
					return 0, 0, false
				}
			} else {
				item := [1]any{value}
				p, n, ok = capture.RetainedAncillaryCosts(item[:])
				if !ok {
					return 0, 0, false
				}
				n -= uint64(unsafe.Sizeof(any(nil))) // array slot counted above
			}
			if n > math.MaxUint64-contextBytes || p > math.MaxUint64-contextPayload {
				return 0, 0, false
			}
			contextBytes += n
			contextPayload += p
		}
	}
	if count > 0 && contextBytes > (math.MaxUint64-uint64(bytes-payload))/uint64(count) {
		return 0, 0, false
	}
	if count > 0 && contextPayload > (math.MaxUint64-uint64(payload))/uint64(count) {
		return 0, 0, false
	}
	return uint64(payload) + contextPayload*uint64(count), uint64(bytes-payload) + contextBytes*uint64(count), true
}

func (p sipPageRetention) ReservePages(count int, context reassembly.AssemblerContext) bool {
	var original *tcpOriginalMarker
	if context != nil {
		original = tcpOriginalFromCapture(context.GetCaptureInfo())
	}
	payload, metadata, ok := pageSIPCosts(count, context)
	var err error
	if !ok || (original != nil && original.lease.Owner() != p.owner) {
		err = sipretention.ErrTooLarge
	} else {
		err = p.owner.Reserve(payload, metadata)
	}
	if err != nil && p.onError != nil {
		p.onError(err)
	}
	if err == nil {
		original.hold(count)
	}
	return err == nil
}
func (p sipPageRetention) ReleasePages(count int, context reassembly.AssemblerContext) {
	payload, metadata, ok := pageSIPCosts(count, context)
	if !ok {
		panic("invalid SIP page retention release")
	}
	if context != nil {
		tcpOriginalFromCapture(context.GetCaptureInfo()).release(count)
	}
	p.owner.Release(payload, metadata)
}

func sipFixedStreamCosts() (uint64, uint64) {
	// Both directions own their bufio buffer and bounded line/string scratch.
	payload := uint64(2 * (4096 + 4*max(resyncWindowBytes, maxSIPHeaderLineLength)))
	metadata := uint64(2*unsafe.Sizeof(bufferedSIPStream{})+2*streamBufferSize*unsafe.Sizeof(streamChunk{})+2*unsafe.Sizeof(CallIDDetector{})+2*unsafe.Sizeof(streamChunkReader{})+2*unsafe.Sizeof(sipReplayReader{})) + uint64(reassembly.ConnectionRetentionBytes()) + 2*sharedsip.MaxMessageSize + 2*sipDrainSignalMetadataBytes
	return payload, metadata
}
