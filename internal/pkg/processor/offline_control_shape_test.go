//go:build processor || tap || all

package processor

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type offlineShapeServer struct {
	grpc.ServerStream
	message *data.ReliablePacketMessage
	sent    []*data.ReliablePacketControl
}

func (s *offlineShapeServer) Context() context.Context                   { return context.Background() }
func (s *offlineShapeServer) Recv() (*data.ReliablePacketMessage, error) { return s.message, nil }
func (s *offlineShapeServer) Send(c *data.ReliablePacketControl) error {
	s.sent = append(s.sent, c)
	return nil
}

func TestReliableOfflineMalformedOpenRefusesBeforeReadiness(t *testing.T) {
	for _, variant := range []string{"wrong wire profile", "unknown field", "current capture", "nil"} {
		t.Run(variant, func(t *testing.T) {
			message := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "capture", DestinationId: "central", AckScope: "central"}}
			switch variant {
			case "wrong wire profile":
				message.ProtoReflect().SetUnknown([]byte{0x6a, 0})
			case "unknown field":
				message.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1})
			case "current capture":
				message.CurrentCapture = true
			case "nil":
				message = nil
			}
			var before proto.Message
			if message != nil {
				wire, err := proto.Marshal(message)
				require.NoError(t, err)
				message = &data.ReliablePacketMessage{}
				require.NoError(t, proto.Unmarshal(wire, message), "actual protobuf decoding preserves wrong-wire scalar shadows")
				before = proto.Clone(message)
			}
			stream := &offlineShapeServer{message: message}
			// No manager, signer, store or worker exists. Reaching any readiness setup
			// would panic, so the refusal proves it precedes side effects.
			p := &Processor{}
			err := p.StreamReliablePackets(stream)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Empty(t, stream.sent)
			require.Nil(t, p.packetCustody)
			if message != nil {
				require.True(t, proto.Equal(before, message))
			}
		})
	}
}
