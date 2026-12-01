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
func (p *Processor) openLivePacketRelay(ctx context.Context, origin string, retired <-chan struct{}, tcpVersion uint32) (upstream.LiveFragmentRelay, context.Context, func(), error) {
	release, err := p.attachLiveFragmentRelay(origin)
	if err != nil {
		return nil, nil, nil, err
	}
	terminal := p.supportsLiveFragmentIngress()
	unsupported := packetwire.ErrLiveFragmentOriginalsUnsupported
	if tcpVersion != 0 {
		terminal = p.supportsLiveTCPOriginals()
		unsupported = packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if terminal {
		return nil, ctx, release, nil
	}
	if !p.supportsLiveFragmentPacketRelay() || tcpVersion != 0 && !p.supportsBestEffortLiveTCPVersion(tcpVersion) {
		release()
		return nil, nil, nil, status.Error(codes.FailedPrecondition, unsupported.Error())
	}
	forwardCtx, cancel := context.WithCancelCause(ctx)
	go func() {
		select {
		case <-forwardCtx.Done():
		case <-retired:
			cancel(packetRegistrationRetired(ctx))
		}
	}()
	open := p.upstreamManager.OpenLiveFragmentRelay
	if tcpVersion != 0 {
		open = func(ctx context.Context, origin string) (upstream.LiveFragmentRelay, error) {
			return p.upstreamManager.OpenLiveTCPRelayForVersion(ctx, origin, tcpVersion)
		}
	}
	relay, err := open(forwardCtx, origin)
	if err != nil {
		err = livePacketRelayError(forwardCtx, err)
		cancel(nil)
		release()
		return nil, nil, nil, err
	}
	go func() {
		select {
		case <-forwardCtx.Done():
		case <-relay.RouteDone():
			cancel(status.Error(codes.Unavailable, "live packet relay route retired"))
		}
	}()
	closeRoute := func() {
		cancel(nil)
		if err := relay.CloseSend(); err != nil {
			logger.Error("Close upstream live packet stream", "origin", origin, "error", err)
		}
		release()
	}
	return relay, forwardCtx, closeRoute, nil
}

func livePacketRelayError(ctx context.Context, err error) error {
	if rpc, ok := status.FromError(err); ok && rpc.Code() != codes.Canceled && rpc.Code() != codes.DeadlineExceeded {
		return err
	}
	if cause := context.Cause(ctx); cause != nil {
		if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
			return status.FromContextError(cause).Err()
		}
		return cause
	}
	if errors.Is(err, packetwire.ErrLiveFragmentOriginalsUnsupported) || errors.Is(err, packetwire.ErrLiveTCPOriginalsUnsupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if errors.Is(err, io.EOF) {
		return status.Error(codes.Unavailable, "upstream live packet stream closed")
	}
	return err
}

func forwardLivePacketBatch(ctx context.Context, relay upstream.LiveFragmentRelay, batch *data.PacketBatch) (data.FlowControl, error) {
	if err := relay.Send(batch); err != nil {
		if errors.Is(err, io.EOF) {
			// The sending side can close before the peer's status arrives.
			if _, receiveErr := relay.Recv(); receiveErr != nil {
				err = receiveErr
			}
		}
		return data.FlowControl_FLOW_CONTINUE, livePacketRelayError(ctx, err)
	}
	ack, err := relay.Recv()
	if err != nil {
		return data.FlowControl_FLOW_CONTINUE, livePacketRelayError(ctx, err)
	}
	if ack.AckSequence != batch.Sequence {
		return data.FlowControl_FLOW_CONTINUE, status.Error(codes.FailedPrecondition, "upstream live packet acknowledgement does not match the batch")
	}
	return ack.FlowControl, nil
}
