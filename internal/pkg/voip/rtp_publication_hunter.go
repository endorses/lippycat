//go:build hunter || all

package voip

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// One raw capture record may produce one immediate RTP publication. Its
// backing remains owned by the finite reader until the ordered drain returns.
type finiteRTPPublication struct {
	mu       sync.Mutex
	enabled  bool
	draining bool
	pending  selectedRTPPublication
	buffered *bufferedRTPPublication
	failure  error
}

type selectedRTPPublication struct {
	info        capture.PacketInfo
	metadata    *data.PacketMetadata
	direct      []string
	inherited   []string
	proof       []byte
	association func() bool
	authority   func() bool
	local       *pipeline.LocalSelectionProof
}

func (p *VoIPPacketProcessor) SetFiniteRTPPublication(enabled bool) {
	owner := &p.udpHandler.finiteRTP
	owner.mu.Lock()
	owner.enabled = enabled
	owner.mu.Unlock()
}

// RetainsFiniteInput keeps the reader's backing charge while the selected
// immediate RTP product waits for forwarding capacity.
func (p *VoIPPacketProcessor) RetainsFiniteInput() bool {
	owner := &p.udpHandler.finiteRTP
	owner.mu.Lock()
	defer owner.mu.Unlock()
	return owner.pending.info.Packet != nil
}

func (h *UDPPacketHandler) parkFiniteRTP(work selectedRTPPublication) bool {
	owner := &h.finiteRTP
	owner.mu.Lock()
	defer owner.mu.Unlock()
	if !owner.enabled {
		return false
	}
	if owner.pending.info.Packet != nil || owner.buffered != nil {
		// Finite input is processed by one capture worker that drains this slot
		// between records. Never replace an already accepted older original.
		owner.failLocked(errors.New("overlapping finite RTP publications"))
		return true
	}
	owner.pending = work
	return true
}

// DrainFiniteRTPPublication runs outside packet processing and capture policy
// locks. The shared forwarding admission rechecks the original proof.
func (p *VoIPPacketProcessor) DrainFiniteRTPPublication(ctx context.Context) error {
	h := p.udpHandler
	owner := &h.finiteRTP
	owner.mu.Lock()
	if owner.draining {
		owner.failLocked(errors.New("concurrent finite RTP publication drain"))
	}
	work := owner.pending
	buffered := owner.buffered
	if work.info.Packet == nil && buffered == nil || owner.draining {
		err := owner.failure
		owner.mu.Unlock()
		return err
	}
	owner.draining = true
	owner.mu.Unlock()
	var err error
	if buffered != nil {
		err = h.publishBufferedRTP(ctx, buffered)
	} else {
		err = forwardPacketInfoWithSelectionChecksContext(ctx, h.forwarder, work.info, work.metadata, work.direct, work.inherited, work.proof, work.association, work.authority, work.local, nil)
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	owner.pending = selectedRTPPublication{}
	owner.buffered = nil
	owner.draining = false
	if err != nil && !errors.Is(err, ErrDetachedPacketSelectionRejected) {
		owner.failLocked(fmt.Errorf("publish finite RTP packet: %w", err))
	}
	return owner.failure
}

func (h *UDPPacketHandler) discardPendingRTP() {
	owner := &h.finiteRTP
	owner.mu.Lock()
	if owner.draining {
		owner.mu.Unlock()
		return
	}
	buffered := owner.buffered
	owner.buffered = nil
	owner.pending = selectedRTPPublication{}
	owner.mu.Unlock()
	if buffered != nil {
		buffered.release()
	}
}

func (owner *finiteRTPPublication) failLocked(err error) {
	if owner.failure == nil {
		owner.failure = err
	}
}
