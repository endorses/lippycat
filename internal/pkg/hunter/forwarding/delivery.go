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

// ErrReplayTransportRetired means the exact RPC ended before the requested
// send or half-close was attempted. A successor may use the pending work only
// after the connection verifies the retired RPC's acknowledgement frontier.
var ErrReplayTransportRetired = errors.New("best-effort replay transport retired before handoff")

type deliveryRequest struct {
	ctx          context.Context
	done         chan error
	finishReplay bool
}

type replayDeliveryFinisher interface{ FinishReplaySend(context.Context) error }

// WaitDelivery asks the sole best-effort sender to settle its accepted memory
// and legacy disk queues. Call only after production (including native workers
// and the final seal) has joined, with no future queue additions. It neither
// seals a partial batch nor cancels transport, and still honors PAUSE/SLOW.
// Success means local send settlement, not a receiver acknowledgement. Ordinary
// selection refusal and already-accounted local queue/read losses are settled;
// failed or uncertain transport handoffs remain incomplete for this manager.
func (m *Manager) WaitDelivery(ctx context.Context) error {
	return m.waitDelivery(ctx, false)
}

// FinishReplayDelivery joins the externally owned finite producer's sealed
// queue, half-closes the exact replay RPC and waits for the receiver's terminal
// status. The caller must first join the producer and all its callbacks. A
// settled confirmation is reusable while this exact sender lifetime is active.
func (m *Manager) FinishReplayDelivery(ctx context.Context) error {
	return m.waitDelivery(ctx, true)
}

// ReplayDeliveryError preserves known incomplete outcomes across connections.
// Use it after the retired sender has joined, including its transport close.
func (m *Manager) ReplayDeliveryError() error {
	if m.config.FiniteReplayQueue == nil {
		return ErrDeliveryUnsupported
	}
	return m.config.FiniteReplayQueue.deliveryError()
}

func (m *Manager) waitDelivery(ctx context.Context, finishReplay bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m == nil {
		return ErrDeliveryIncomplete
	}
	if m.initErr != nil {
		return errors.Join(ErrDeliveryIncomplete, m.initErr)
	}
	if m.config.BatchSink != nil || m.config.DurableSendNext != nil || m.config.FiniteReplayQueue != nil && !m.config.ExternalProducer {
		return ErrDeliveryUnsupported
	}
	if finishReplay && m.config.FiniteReplayQueue == nil {
		return ErrDeliveryUnsupported
	}
	if m.connCtx == nil || m.deliveryRequests == nil || m.deliveryDone == nil {
		return ErrDeliveryIncomplete
	}
	if finishReplay && m.replayFinished.Load() && m.connCtx.Err() == nil {
		return m.config.FiniteReplayQueue.deliveryError()
	}
	stoppedResult := func() error {
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if finishReplay && m.replayFinished.Load() && m.connCtx.Err() == nil {
			return m.config.FiniteReplayQueue.deliveryError()
		}
		if queue := m.config.FiniteReplayQueue; queue != nil {
			if err := queue.deliveryError(); err != nil {
				return err
			}
		}
		return ErrDeliveryIncomplete
	}
	m.streamMu.Lock()
	stream := m.stream
	m.streamMu.Unlock()
	if stream == nil || m.senderStopped.Load() || m.connCtx.Err() != nil {
		return stoppedResult()
	}
	if _, supported := stream.(replayDeliveryFinisher); finishReplay && !supported {
		return ErrDeliveryUnsupported
	}
	request := deliveryRequest{ctx: ctx, done: make(chan error, 1), finishReplay: finishReplay}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.connCtx.Done():
		return stoppedResult()
	case <-m.deliveryDone:
		return stoppedResult()
	case m.deliveryRequests <- request:
	}
	requestResult := func(err error) error {
		if canceled := ctx.Err(); canceled != nil {
			return canceled
		}
		if finishReplay && err == nil && m.connCtx.Err() != nil {
			return stoppedResult()
		}
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.connCtx.Done():
	case <-m.deliveryDone:
	case err := <-request.done:
		return requestResult(err)
	}
	// Finishing the replay exits the sender. Preserve the settled result
	// when its acknowledgement and retirement are both ready to receive.
	select {
	case err := <-request.done:
		return requestResult(err)
	default:
		return stoppedResult()
	}
}

func (m *Manager) completeDelivery(request *deliveryRequest) {
	var err error
	if queue := m.config.FiniteReplayQueue; queue != nil {
		err = queue.deliveryError()
	}
	if err == nil && (m.deliveryIncomplete.Load() || m.connCtx.Err() != nil) {
		err = ErrDeliveryIncomplete
	}
	if request.finishReplay && m.connCtx.Err() == nil {
		// A locally incomplete replay can still have submitted an accepted
		// prefix. Finish that exact stream and retain the incomplete result.
		var finishErr error
		m.streamMu.Lock()
		finisher, ok := m.stream.(replayDeliveryFinisher)
		m.streamMu.Unlock()
		if !ok {
			finishErr = ErrDeliveryUnsupported
		} else if cause := finisher.FinishReplaySend(request.ctx); cause != nil {
			finishErr = errors.Join(ErrDeliveryIncomplete, cause)
		}
		if finishErr == nil {
			m.replayFinished.Store(true)
		} else if !errors.Is(finishErr, ErrReplayTransportRetired) {
			m.markDeliveryIncomplete()
		}
		if finishErr != nil {
			err = errors.Join(err, finishErr)
		}
	}
	// Exactly one sender acknowledgement; capacity one permits a canceled
	// caller to leave without an acknowledgement goroutine or sender blockage.
	request.done <- err
}
