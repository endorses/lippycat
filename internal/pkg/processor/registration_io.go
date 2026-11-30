//go:build processor || tap || all

package processor

import (
	"context"

	"google.golang.org/grpc/status"
)

// registrationIO runs transport operations serially for a versioned handler.
// A blocked gRPC operation is released when handler return cancels its stream.
// The worker may own only the transport and its current immutable message.
func registrationIO[Request, Response any](ctx context.Context, retired <-chan struct{}, retiredErr error, transport func(Request) (Response, error)) (func(Request) (Response, error), func()) {
	if retired == nil {
		return transport, func() {}
	}
	type result struct {
		message Response
		err     error
	}
	requests := make(chan Request)
	results := make(chan result)
	stop := make(chan struct{})
	go func() {
		for {
			var req Request
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-retired:
				return
			case req = <-requests:
			}
			msg, err := transport(req)
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-retired:
				return
			case results <- result{msg, err}:
			}
		}
	}()
	call := func(req Request) (Response, error) {
		var zero Response
		select {
		case <-retired:
			return zero, retiredErr
		default:
		}
		select {
		case <-ctx.Done():
			return zero, status.FromContextError(ctx.Err()).Err()
		case <-retired:
			return zero, retiredErr
		case requests <- req:
		}
		select {
		case <-ctx.Done():
			return zero, status.FromContextError(ctx.Err()).Err()
		case <-retired:
			return zero, retiredErr
		case r := <-results:
			if err := ctx.Err(); err != nil {
				return zero, status.FromContextError(err).Err()
			}
			select {
			case <-retired:
				return zero, retiredErr
			default:
				return r.message, r.err
			}
		}
	}
	return call, func() { close(stop) }
}

func registrationSend[T any](ctx context.Context, retired <-chan struct{}, retiredErr error, send func(*T) error) (func(*T) error, func()) {
	if retired == nil {
		return send, func() {}
	}
	call, stop := registrationIO(ctx, retired, retiredErr, func(message *T) (struct{}, error) {
		return struct{}{}, send(message)
	})
	return func(message *T) error {
		_, err := call(message)
		return err
	}, stop
}
