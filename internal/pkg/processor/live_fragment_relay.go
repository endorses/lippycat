//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"io"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Every origin uses one bounded, versioned stream through each packet relay.
// Retiring either adjacent registration ends the route, including while idle.
func (p *Processor) openLiveFragmentRelay(ctx context.Context, origin string, retired <-chan struct{}) (upstream.LiveFragmentRelay, context.Context, func(), error) {
	release, err := p.attachLiveFragmentRelay(origin)
	if err != nil {
		return nil, nil, nil, err
	}
	if p.supportsLiveFragmentIngress() {
		return nil, ctx, release, nil
	}
	if !p.supportsLiveFragmentPacketRelay() {
		release()
		return nil, nil, nil, status.Error(codes.FailedPrecondition, packetwire.ErrLiveFragmentOriginalsUnsupported.Error())
	}
	forwardCtx, cancel := context.WithCancelCause(ctx)
	go func() {
		select {
		case <-forwardCtx.Done():
		case <-retired:
			cancel(packetRegistrationRetired(ctx))
		}
	}()
	relay, err := p.upstreamManager.OpenLiveFragmentRelay(forwardCtx, origin)
	if err != nil {
		err = liveFragmentRelayError(forwardCtx, err)
		cancel(nil)
		release()
		return nil, nil, nil, err
	}
	go func() {
		select {
		case <-forwardCtx.Done():
		case <-relay.RouteDone():
			cancel(status.Error(codes.Unavailable, "live fragment relay route retired"))
		}
	}()
	closeRoute := func() {
		cancel(nil)
		if err := relay.CloseSend(); err != nil {
			logger.Error("Close upstream live fragment stream", "origin", origin, "error", err)
		}
		release()
	}
	return relay, forwardCtx, closeRoute, nil
}

func liveFragmentRelayError(ctx context.Context, err error) error {
	if rpc, ok := status.FromError(err); ok && rpc.Code() != codes.Canceled && rpc.Code() != codes.DeadlineExceeded {
		return err
	}
	if cause := context.Cause(ctx); cause != nil {
		if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
			return status.FromContextError(cause).Err()
		}
		return cause
	}
	if errors.Is(err, packetwire.ErrLiveFragmentOriginalsUnsupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if errors.Is(err, io.EOF) {
		return status.Error(codes.Unavailable, "upstream live fragment stream closed")
	}
	return err
}

func forwardLiveFragmentBatch(ctx context.Context, relay upstream.LiveFragmentRelay, batch *data.PacketBatch) (data.FlowControl, error) {
	if err := relay.Send(batch); err != nil {
		return data.FlowControl_FLOW_CONTINUE, liveFragmentRelayError(ctx, err)
	}
	ack, err := relay.Recv()
	if err != nil {
		return data.FlowControl_FLOW_CONTINUE, liveFragmentRelayError(ctx, err)
	}
	if ack.AckSequence != batch.Sequence {
		return data.FlowControl_FLOW_CONTINUE, status.Error(codes.FailedPrecondition, "upstream live fragment acknowledgement does not match the batch")
	}
	return ack.FlowControl, nil
}
