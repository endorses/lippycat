package tlsutil

import (
	"context"

	"google.golang.org/grpc"
)

// ClientTransportPolicyDialOptions supplements early transport validation with
// policy checks on reused connections. It supplies no credentials and reloads
// no credential files. Receive-side traffic and already-open streams are not
// retroactively closed when the process environment changes.
func ClientTransportPolicyDialOptions(tlsEnabled, skipVerify bool) []grpc.DialOption {
	validate := func() error { return ValidateClientTransport(tlsEnabled, skipVerify) }
	return []grpc.DialOption{
		grpc.WithChainUnaryInterceptor(func(ctx context.Context, method string, request, response any, connection *grpc.ClientConn, invoke grpc.UnaryInvoker, options ...grpc.CallOption) error {
			if err := validate(); err != nil {
				return err
			}
			return invoke(ctx, method, request, response, connection, options...)
		}),
		grpc.WithChainStreamInterceptor(func(ctx context.Context, description *grpc.StreamDesc, connection *grpc.ClientConn, method string, open grpc.Streamer, options ...grpc.CallOption) (grpc.ClientStream, error) {
			if err := validate(); err != nil {
				return nil, err
			}
			stream, err := open(ctx, description, connection, method, options...)
			if err != nil {
				return nil, err
			}
			return &policyClientStream{ClientStream: stream, validate: validate}, nil
		}),
	}
}

type policyClientStream struct {
	grpc.ClientStream
	validate func() error
}

func (s *policyClientStream) SendMsg(message any) error {
	if err := s.validate(); err != nil {
		return err
	}
	return s.ClientStream.SendMsg(message)
}
func (s *policyClientStream) CloseSend() error {
	if err := s.validate(); err != nil {
		return err
	}
	return s.ClientStream.CloseSend()
}
