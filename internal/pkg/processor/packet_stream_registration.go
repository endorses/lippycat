//go:build processor || tap || all

package processor

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Stage confirmation only after the Open has passed route-specific readiness.
// gRPC flushes it with the first control, outside all registration locks.
func confirmPacketStream(stream interface {
	Context() context.Context
	SetHeader(metadata.MD) error
}) error {
	if md := streamregistration.Packet.Confirmation(stream.Context()); len(md) != 0 {
		return stream.SetHeader(md)
	}
	return nil
}

// packetStreamIO lets a versioned handler retire while a peer is silent or its
// receive window is full. The handler calls recv and send serially. One worker
// performs each requested gRPC call. A blocked call keeps only the transport
// and its current message until gRPC cancels it on handler return. Processing,
// custody and the replay pass stay with the handler.
func packetStreamIO[M, C any](ctx context.Context, retired <-chan struct{}, stream grpc.BidiStreamingServer[M, C]) (func() (*M, error), func(*C) error, func()) {
	if retired == nil {
		return stream.Recv, stream.Send, func() {}
	}
	type result struct {
		message *M
		err     error
	}
	requests := make(chan *C) // nil requests a Recv, otherwise send this immutable control
	results := make(chan result)
	stop := make(chan struct{})
	go func() {
		for {
			var control *C
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-retired:
				return
			case control = <-requests:
			}
			var r result
			if control == nil {
				r.message, r.err = stream.Recv()
			} else {
				r.err = stream.Send(control)
			}
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-retired:
				return
			case results <- r:
			}
		}
	}()
	call := func(control *C) (*M, error) {
		// Avoid starting another gRPC operation on an already retired stream.
		select {
		case <-retired:
			return nil, packetRegistrationRetired(ctx)
		default:
		}
		select {
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-retired:
			return nil, packetRegistrationRetired(ctx)
		case requests <- control:
		}
		select {
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		case <-retired:
			return nil, packetRegistrationRetired(ctx)
		case r := <-results:
			if err := ctx.Err(); err != nil {
				return nil, status.FromContextError(err).Err()
			}
			select {
			case <-retired:
				return nil, packetRegistrationRetired(ctx)
			default:
				return r.message, r.err
			}
		}
	}
	return func() (*M, error) { return call(nil) }, func(control *C) error {
		_, err := call(control)
		return err
	}, func() { close(stop) }
}

func packetRegistrationRetired(ctx context.Context) error {
	return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "packet stream registration was replaced")
}
