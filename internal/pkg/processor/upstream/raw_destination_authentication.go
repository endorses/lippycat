package upstream

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// AuthenticateDestination forwards a bounded challenge through the committed
// packet route. Only the relay routing field changes; authority decisions remain
// opaque, and this call neither opens a producer nor claims packet custody.
func (m *Manager) AuthenticateDestination(ctx context.Context, request *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
	if err := packetreceipt.ValidateDestinationAuthRequest(request); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	conn, generation := m.conn, m.generation
	packetMode := m.config.ForwardMode != "events"
	available := packetMode && conn != nil && generation != nil && generation.accepting.Load() && generation.ctx.Err() == nil
	m.mu.Unlock()
	if !available {
		return nil, errors.New("upstream packet authentication route unavailable")
	}
	forwarded := proto.Clone(request).(*data.RawDestinationAuthRequest)
	forwarded.RelayId = m.config.ProcessorID
	if forwarded.RelayId == "" {
		return nil, errors.New("upstream packet authentication requires relay identity")
	}
	if err := packetreceipt.ValidateDestinationAuthRequest(forwarded); err != nil {
		return nil, err
	}
	rpcCtx, cancel := context.WithTimeout(ctx, m.config.Failover.AttemptTimeout)
	defer cancel()
	stop := context.AfterFunc(generation.ctx, cancel)
	defer stop()
	statement, err := data.NewReliablePacketServiceClient(conn).AuthenticateDestination(rpcCtx, forwarded,
		grpc.MaxCallSendMsgSize(packetreceipt.MaxDestinationAuthenticationRequestBytes),
		grpc.MaxCallRecvMsgSize(packetreceipt.MaxDestinationAuthenticationStatementBytes))
	if err != nil {
		return nil, err
	}
	if statement == nil || proto.Size(statement) > packetreceipt.MaxDestinationAuthenticationStatementBytes {
		return nil, errors.New("invalid upstream packet authentication response size")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := rpcCtx.Err(); err != nil {
		return nil, err
	}
	if m.conn != conn || m.generation != generation || !generation.accepting.Load() || generation.ctx.Err() != nil {
		return nil, errors.New("upstream packet authentication route replaced")
	}
	return statement, nil
}
