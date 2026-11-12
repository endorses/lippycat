//go:build li

package li

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/internal/pkg/types"
)

// ResolveReplayObservationContext reuses a retained logical decision without
// refreshing evidence, publication activity or any logical deadline. Expired or
// missing decisions use the ordinary raw Call-ID hash without allocating state.
// It joins the original bounded reservation if persistence is still pending.
func (c *CallCorrelator) ResolveReplayObservationContext(ctx context.Context, pkt *types.PacketDisplay) (CallCorrelationDecision, error) {
	// A cancellation return must not leave a worker borrowing the caller's packet.
	// Replay lookup inspects only the original logical Call-ID.
	var snapshot *types.PacketDisplay
	bytes := 0
	if pkt != nil && pkt.VoIPData != nil {
		snapshot = &types.PacketDisplay{VoIPData: &types.VoIPMetadata{CallID: pkt.VoIPData.CallID}}
		bytes = 2048 + len(pkt.VoIPData.CallID)
	}
	result := make(chan CallCorrelationDecision, 1)
	if err := c.ResolveReplayObservationAsync(ctx, snapshot, bytes, func(d CallCorrelationDecision) { result <- d }); err != nil {
		return CallCorrelationDecision{}, err
	}
	select {
	case decision := <-result:
		return decision, nil
	case <-ctx.Done():
		return CallCorrelationDecision{}, ctx.Err()
	case <-c.stop:
		return CallCorrelationDecision{}, errors.New("LI correlation closed")
	}
}

// ResolveReplayObservationAsync accepts immutable caller-owned snapshots using
// the same bounded FIFO and original persistence outcome as ordinary resolution.
// It never opens a response wait or allocates new logical correlation evidence.
func (c *CallCorrelator) ResolveReplayObservationAsync(ctx context.Context, pkt *types.PacketDisplay, bytes int, fn func(CallCorrelationDecision)) error {
	return c.resolveAsync(ctx, pkt, nil, bytes, fn, true)
}

// replayObservationLocked only reads an existing live record. The caller has
// already expired the requested record under the same mutex.
func (c *CallCorrelator) replayObservationLocked(pkt *types.PacketDisplay) CallCorrelationDecision {
	if pkt == nil || pkt.VoIPData == nil || pkt.VoIPData.CallID == "" {
		return CallCorrelationDecision{}
	}
	callID := pkt.VoIPData.CallID
	result := CallCorrelationDecision{CallID: callID, CorrelationID: hashCorrelationCallID(callID), Reason: "replay_without_retained_decision"}
	if len(callID) > correlationMaxValue || !validCorrelationParentID(callID) {
		result.Reason = "invalid"
		return result
	}
	if record := c.records[callID]; record != nil {
		return record.decision
	}
	return result
}
