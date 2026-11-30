//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (runtime *packetCustody) notify() {
	select {
	case runtime.wake <- struct{}{}:
	default:
	}
}

// These descriptors belong only to accepted durable sessions, whose permanent
// store history supplies the configured aggregate bound. They grant no capture
// selection or logical call ownership.
func (p *Processor) rawCustodyConsumer(id *data.RawPacketIdentity) (*rawConsumerOwner, error) {
	runtime := p.packetCustody
	key := captureRecordKey(id, 0)
	runtime.currentMu.Lock()
	defer runtime.currentMu.Unlock()
	if owner := runtime.consumers[key]; owner != nil {
		return owner, nil
	}
	if len(runtime.consumers) >= runtime.store.SessionLimit() {
		return nil, errors.New("raw consumer session limit reached")
	}
	owner := newRawConsumerOwner(runtime.notify)
	if runtime.consumers == nil {
		runtime.consumers = make(map[currentPacketKey]*rawConsumerOwner)
	}
	runtime.consumers[key] = owner
	return owner, nil
}

// settleRawRetirements runs on the same owner as Pending/Processed. The store's
// durable seal excludes new parent batches globally. Active callbacks may still
// transfer custody to child consumers before releasing their original lease.
// Never wait for those callbacks here: another pending session may contain their
// required response evidence.
func (p *Processor) settleRawRetirements(ctx context.Context) error {
	runtime := p.packetCustody
	pending, err := runtime.store.PendingRetirements(runtime.store.SessionLimit())
	if err != nil {
		return err
	}
	var ready []*data.RawPacketIdentity
	for _, id := range pending {
		p.callCompositionMu.Lock()
		capture := p.preparedSessions[captureRecordKey(id, 0)]
		p.callCompositionMu.Unlock()
		runtime.currentMu.Lock()
		currentOwner := runtime.consumers[captureRecordKey(id, 0)]
		runtime.currentMu.Unlock()
		if capture != nil && currentOwner != nil && !currentOwner.Ready() {
			continue
		}
		if capture != nil {
			if err := capture.Finish(ctx); err != nil {
				return fmt.Errorf("finish remote file capture: %w", err)
			}
		}
		runtime.currentMu.Lock()
		owner := runtime.consumers[captureRecordKey(id, 0)]
		runtime.currentMu.Unlock()
		if owner == nil || owner.SealAndReady() {
			ready = append(ready, id)
		}
	}
	if len(ready) == 0 {
		return nil
	}
	if err := p.flushRawCustodyOutputs(ctx); err != nil {
		return err
	}
	for _, id := range ready {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.upstreamEventRouter != nil {
			nodeID, _ := p.eventSource(id.SourceId)
			if err := p.upstreamEventRouter.WaitForSourceCustody(ctx, nodeID); err != nil {
				return fmt.Errorf("settle raw custody upstream events: %w", err)
			}
		}
		if _, err := runtime.store.CompleteRetirement(id); err != nil {
			return err
		}
		runtime.currentMu.Lock()
		delete(runtime.consumers, captureRecordKey(id, 0))
		runtime.currentMu.Unlock()
	}
	return nil
}

// Transport retirement settles admitted output without ending shared live calls,
// parser domains or LI logical correlations. It does not assert capture EOF or
// reconstruct protocol state whose processed raw payload was already released.
func (p *Processor) flushRawCustodyOutputs(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.eventDispatcher != nil {
		if err := p.eventDispatcher.Flush(ctx); err != nil {
			return fmt.Errorf("flush raw custody events: %w", err)
		}
	}
	if p.pcapWriter != nil {
		if err := p.pcapWriter.Flush(ctx); err != nil {
			return fmt.Errorf("flush raw custody PCAP: %w", err)
		}
	}
	if p.sessionOutputManager != nil {
		if err := p.sessionOutputManager.Flush(ctx); err != nil {
			return fmt.Errorf("flush raw custody call output: %w", err)
		}
	}
	if p.autoRotatePcapWriter != nil {
		if err := p.autoRotatePcapWriter.Flush(); err != nil {
			return fmt.Errorf("flush raw custody rotating PCAP: %w", err)
		}
	}
	if p.tlsKeylogWriter != nil {
		if err := p.tlsKeylogWriter.Flush(ctx); err != nil {
			return fmt.Errorf("flush raw custody TLS keys: %w", err)
		}
	}
	return ctx.Err()
}

// The RPC waits without holding currentMu or any store lock. A disconnected or
// replaced stream leaves the durable request for the processing owner and a
// later authenticated retry. Only a committed tombstone may supply a receipt.
func (p *Processor) waitRawRetirement(ctx context.Context, message *data.ReliablePacketMessage, generationValid func() bool) (*data.RawPacketReceipt, error) {
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !generationValid() {
			return nil, status.Error(codes.FailedPrecondition, "raw source registration replaced")
		}
		if p.filterProcessingBlocked() {
			return nil, status.Error(codes.Unavailable, "raw policy not ready")
		}
		receipt, _, err := p.packetCustody.store.Accept(message)
		if err == nil {
			return receipt, nil
		}
		if !errors.Is(err, packetreceipt.ErrRetirementPending) {
			return nil, status.Errorf(codes.FailedPrecondition, "raw retirement rejected: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
