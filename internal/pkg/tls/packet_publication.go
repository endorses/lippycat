//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
)

// One selected original pins the ordered frontier and keeps its proof and
// metadata charged until the detached publisher returns.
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

// DrainFinitePublication runs outside its enclosing forwarding transaction.
// The graph stays pinned while the publisher waits for producer capacity.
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
			p.releaseRetiredOriginals()
		}
		p.ingress.Unlock()
	}
}

func (p *PacketProcessor) settlePublication(o *packetOriginal, retained *packetRelease, err error) {
	if err == nil {
		o.published = true
		p.addCounter(&p.stats.ForwardedPackets, 1)
		return
	}
	retained.release()
	if errors.Is(err, ErrPacketSelectionRejected) {
		o.selectionRejected = true
		return
	}
	p.publicationRefused(o, "forward")
}
