package dns

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
)

// A single publication pins the ordered frontier, its selected proof and the
// native metadata reservation until the producer can settle it.
type packetPublication struct {
	original  *packetOriginal
	metadata  *data.PacketMetadata
	forward   func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
	retained  *packetRelease
	workspace uint64
	resolved  bool
}

func (p *PacketProcessor) SetFinitePublication(enabled bool) {
	p.ingress.Lock()
	p.finitePublish = enabled
	p.ingress.Unlock()
}

// DrainFinitePublication runs after the enclosing forwarding transaction has
// released its processing lock and capture producer borrow. The native graph
// unlocks before each capacity wait and advances only after its exact result.
func (p *PacketProcessor) DrainFinitePublication(ctx context.Context) {
	if ctx == nil {
		ctx = p.ctx
	}
	p.publicationMu.Lock()
	defer p.publicationMu.Unlock()
	for {
		p.ingress.Lock()
		if !p.finitePublish && p.publication.original == nil {
			p.ingress.Unlock()
			return
		}
		p.retireReady()
		work := p.publication
		p.ingress.Unlock()
		if work.original == nil {
			return
		}

		err := work.forward(ctx, work.original.info, work.metadata, func() bool { return true }, work.retained.release)

		p.ingress.Lock()
		p.publication = packetPublication{}
		p.release(work.workspace)
		p.settlePublication(work.original, work.retained, err)
		if work.resolved {
			p.retireResolvedOriginal(work.original)
		}
		p.ingress.Unlock()
	}
}

func (p *PacketProcessor) settlePublication(original *packetOriginal, retained *packetRelease, err error) {
	if err == nil {
		original.published = true
		p.addCounter(&p.stats.ForwardedPackets, 1)
		return
	}
	retained.release()
	if errors.Is(err, ErrPacketSelectionRejected) {
		original.selectionRejected = true
		return
	}
	p.publicationRefused(original, "forward")
}
