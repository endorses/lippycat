//go:build processor || tap || all

package processor

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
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
	call, stop := registrationIO(ctx, retired, packetRegistrationRetired(ctx), func(control *C) (*M, error) {
		if control == nil {
			return stream.Recv()
		}
		return nil, stream.Send(control)
	})
	return func() (*M, error) { return call(nil) }, func(control *C) error {
		_, err := call(control)
		return err
	}, stop
}

func packetRegistrationRetired(ctx context.Context) error {
	return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "packet stream registration was replaced")
}
