package source

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// ErrFinitePayloadCoexistence means a finite raw record and its concurrently
// produced analysis cannot coexist within the configured payload allowance.
var ErrFinitePayloadCoexistence = errors.New("finite raw and derived packet payloads exceed forwarding allowance")

// finiteRawPayloadGate serializes raw ownership through synchronous processing,
// including time spent in assembler and SMS callbacks. Parser-owned copies and
// previously published products retain their independent lifetimes.
type finiteRawPayloadGate struct {
	mu      sync.Mutex
	held    bool
	arrays  [][]byte
	changed chan struct{}
	pool    *payloadbudget.Pool
	lease   *payloadbudget.Lease
	flush   func()
}

func newFiniteRawPayloadGate(pool *payloadbudget.Pool, flush func()) *finiteRawPayloadGate {
	return &finiteRawPayloadGate{changed: make(chan struct{}), pool: pool, flush: flush}
}

func (g *finiteRawPayloadGate) acquire(ctx context.Context, info capture.PacketInfo) error {
	if g == nil {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		g.mu.Lock()
		if !g.held {
			g.held = true
			g.mu.Unlock()
			var data, extra []byte
			if info.Packet != nil {
				data = info.Packet.Data()
			}
			if info.RADIUS != nil {
				extra = info.RADIUS.Packet
			}
			var lease *payloadbudget.Lease
			var err error
			for {
				if err = ctx.Err(); err != nil {
					break
				}
				poolChanged := g.pool.Changes()
				_, collectorChanged := g.snapshot()
				lease, err = g.pool.TryAcquireWithExtra(info.OriginalRecord(), data, extra)
				if !errors.Is(err, payloadbudget.ErrFull) {
					break
				}
				if g.flush != nil {
					g.flush()
				}
				select {
				case <-poolChanged:
				case <-collectorChanged:
				case <-ctx.Done():
				}
			}
			if err != nil {
				g.release()
				return err
			}
			g.mu.Lock()
			g.lease = lease
			g.arrays = [][]byte{data, extra}
			if original := info.OriginalRecord(); original != nil {
				g.arrays = append(g.arrays, original.Data())
			}
			close(g.changed)
			g.changed = make(chan struct{})
			g.mu.Unlock()
			return nil
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (g *finiteRawPayloadGate) release() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.held {
		return
	}
	g.lease.Release()
	g.lease = nil
	g.held, g.arrays = false, nil
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *finiteRawPayloadGate) snapshot() ([][]byte, <-chan struct{}) {
	if g == nil {
		return nil, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([][]byte(nil), g.arrays...), g.changed
}

func (g *finiteRawPayloadGate) unionBytes(arrays ...[]byte) (uint64, error) {
	if g == nil {
		return payloadbudget.UnionBytes(arrays...)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lease.UnionBytes(arrays...)
}

// notify announces completed collector publication as well as holder changes.
// A successful competing admission can precede append; its eventual append
// must wake a waiter whose earlier partial-batch flush saw no work yet.
func (g *finiteRawPayloadGate) notify() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	close(g.changed)
	g.changed = make(chan struct{})
}

// waitFiniteForwardingPayload runs outside source and policy owner locks.
// Every wake rechecks the raw holder: a later admitted raw record can otherwise
// introduce a callback dependency after the first coexistence check.
func (s *LocalSource) waitFiniteForwardingPayload(envelope *pipeline.PacketEnvelope) error {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		poolChanged := s.forwardingPayloadPool.Changes()
		_, holderChanged := s.finitePayload.snapshot()
		arrays := [][]byte{envelope.Data}
		if envelope.Original != nil {
			arrays = append(arrays, envelope.Original.Data())
		}
		if envelope.RADIUS != nil {
			arrays = append(arrays, envelope.RADIUS.Packet)
		}
		if envelope.Metadata != nil {
			arrays = append(arrays, envelope.Metadata.Payload)
		}
		bytes, err := s.finitePayload.unionBytes(arrays...)
		if err != nil {
			return err
		}
		if limit := s.forwardingPayloadPool.Snapshot().Limit; limit != 0 && bytes > limit {
			return fmt.Errorf("%w: need %d bytes, limit %d", ErrFinitePayloadCoexistence, bytes, limit)
		}
		if err = envelope.ReserveForwardingPayload(s.forwardingPayloadPool); !errors.Is(err, payloadbudget.ErrFull) {
			return err
		}
		// Publishing partial work makes progress independent of batch timers.
		s.sendBatch()
		select {
		case <-poolChanged:
		case <-holderChanged:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
