package capture

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// InitialPacketDiscard reserves the output of a buffer that has never exposed
// Receive. The owner must quiesce packet producers before Discard, and Close the
// reservation before starting normal consumption or opening replacement sources.
// No already exposed consumer channel can be reclaimed by this API.
type InitialPacketDiscard struct {
	mu     sync.Mutex
	buffer *PacketBuffer
	closed bool
}

// ReserveInitialDiscard excludes the first Receive call until Close. It rejects
// an already claimed output without removing packets or changing admission.
func (pb *PacketBuffer) ReserveInitialDiscard() (*InitialPacketDiscard, error) {
	pb.consumerMu.Lock()
	if pb.consumerClaimed {
		pb.consumerMu.Unlock()
		return nil, errors.New("packet buffer output already has a consumer")
	}
	if atomic.LoadInt32(&pb.closed) != 0 || pb.ctx.Err() != nil {
		pb.consumerMu.Unlock()
		return nil, ErrPacketBufferClosed
	}
	return &InitialPacketDiscard{buffer: pb}, nil
}

// Discard removes all packets before its exact merger marker, including both
// input lanes and output already queued or in flight. The context must have a
// deadline. Other control markers are acknowledged but do not end this discard.
// The reservation remains held until Close, including after an error.
func (r *InitialPacketDiscard) Discard(ctx context.Context) (discarded uint64, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, errors.New("initial packet discard reservation is closed")
	}
	if _, ok := ctx.Deadline(); !ok {
		return 0, errors.New("initial packet discard requires a bounded context")
	}
	pb := r.buffer
	ctx, cancel := context.WithCancel(ctx)
	barrier := &packetDrainBarrier{ctx: ctx, emitted: make(chan struct{}), consumed: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- pb.drain(ctx, barrier) }()
	joined := false
	defer func() {
		if err != nil {
			cancel()
		}
		if !joined {
			err = errors.Join(err, <-result)
		}
		cancel()
	}()
	for {
		select {
		case err = <-result:
			joined = true
			return discarded, err
		case <-ctx.Done():
			return discarded, ctx.Err()
		case <-pb.ctx.Done():
			return discarded, pb.ctx.Err()
		case packet, ok := <-pb.mergedCh:
			if !ok {
				return discarded, ErrPacketBufferClosed
			}
			if packet.RunDrainBarrier() {
				if packet.drainBarrier == barrier {
					return discarded, nil
				}
				continue
			}
			packet.ReleaseForwardingPayload()
			discarded++
		}
	}
}

// Close releases startup ownership. A waiting Receive can then claim the output.
// Close is idempotent and never closes the buffer or changes packet admission.
func (r *InitialPacketDiscard) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.buffer.consumerMu.Unlock()
	}
	return nil
}
