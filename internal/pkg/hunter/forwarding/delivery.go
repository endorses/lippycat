//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
)

// ErrDeliveryIncomplete means this transport owner stopped before its barrier,
// or observed an unsuccessful or uncertain best-effort handoff. It does not
// establish receiver custody, unique packet loss, or earlier owners' outcomes.
var ErrDeliveryIncomplete = errors.New("best-effort delivery incomplete")

// ErrDeliveryUnsupported identifies producer-only and reliable sender modes,
// whose completion belongs to their own sink or verified spool protocol.
var ErrDeliveryUnsupported = errors.New("best-effort delivery barrier unsupported")

type deliveryRequest struct {
	ctx  context.Context
	done chan error
}

// WaitDelivery asks the sole best-effort sender to settle its accepted memory
// and legacy disk queues. Call only after production (including native workers
// and the final seal) has joined, with no future queue additions. It neither
// seals a partial batch nor cancels transport, and still honors PAUSE/SLOW.
// Success means local send settlement, not a receiver acknowledgement. Ordinary
// selection refusal and already-accounted local queue/read losses are settled;
// failed or uncertain transport handoffs remain incomplete for this manager.
func (m *Manager) WaitDelivery(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m == nil {
		return ErrDeliveryIncomplete
	}
	if m.initErr != nil {
		return errors.Join(ErrDeliveryIncomplete, m.initErr)
	}
	if m.config.BatchSink != nil || m.config.DurableSendNext != nil {
		return ErrDeliveryUnsupported
	}
	if m.connCtx == nil || m.deliveryRequests == nil || m.deliveryDone == nil {
		return ErrDeliveryIncomplete
	}
	m.streamMu.Lock()
	available := m.stream != nil
	m.streamMu.Unlock()
	if !available || m.senderStopped.Load() || m.connCtx.Err() != nil {
		return ErrDeliveryIncomplete
	}
	request := deliveryRequest{ctx: ctx, done: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.connCtx.Done():
		return ErrDeliveryIncomplete
	case <-m.deliveryDone:
		return ErrDeliveryIncomplete
	case m.deliveryRequests <- request:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.connCtx.Done():
		return ErrDeliveryIncomplete
	case <-m.deliveryDone:
		return ErrDeliveryIncomplete
	case err := <-request.done:
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		return err
	}
}

func (m *Manager) completeDelivery(request *deliveryRequest) {
	var err error
	if m.deliveryIncomplete.Load() || m.connCtx.Err() != nil {
		err = ErrDeliveryIncomplete
	}
	// Exactly one sender acknowledgement; capacity one permits a canceled
	// caller to leave without an acknowledgement goroutine or sender blockage.
	request.done <- err
}
