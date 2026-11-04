//go:build hunter || all

package packetforwarding

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type captureSourceConnection struct {
	grpc.ClientConnInterface
	stream *captureSourceClient
}

func (c captureSourceConnection) NewStream(ctx context.Context, _ *grpc.StreamDesc, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	c.stream.ctx = ctx
	return c.stream, nil
}

type captureSourceClient struct {
	grpc.ClientStream
	ctx      context.Context
	messages []*data.ReliablePacketMessage
}

func (c *captureSourceClient) Context() context.Context { return c.ctx }
func (c *captureSourceClient) SendMsg(message any) error {
	c.messages = append(c.messages, proto.Clone(message.(*data.ReliablePacketMessage)).(*data.ReliablePacketMessage))
	return nil
}

func TestReplaySourceNeverGrantsCurrentAuthorityToNewSequences(t *testing.T) {
	for _, source := range []pipeline.SourceKind{pipeline.SourceLiveCapture, pipeline.SourcePCAPReplay} {
		t.Run(map[pipeline.SourceKind]string{pipeline.SourceLiveCapture: "live", pipeline.SourcePCAPReplay: "file"}[source], func(t *testing.T) {
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private", MaxRecords: 8, Policy: packetspool.DropNew}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			id := spool.Identity()
			batch := &data.PacketBatch{HunterId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{{Data: []byte{1}, ObservationDomain: 7, ObservationDomainKnown: true}}}
			digest, err := packetreceipt.BatchDigest(batch)
			require.NoError(t, err)
			first := &captureSourceClient{}
			stream, err := OpenWithSource(t.Context(), captureSourceConnection{stream: first}, spool, nil, source)
			require.NoError(t, err)
			t.Cleanup(stream.cancel)
			require.NoError(t, stream.Send(batch))
			require.Equal(t, source == pipeline.SourceLiveCapture, first.messages[0].CurrentCapture)

			// A replacement connection must classify the retained prefix as
			// historical, and still classify newly produced file records that way.
			_, err = spool.Enqueue(batch)
			require.NoError(t, err)
			second := &captureSourceClient{}
			replacement, err := OpenWithSource(t.Context(), captureSourceConnection{stream: second}, spool, nil, source)
			require.NoError(t, err)
			t.Cleanup(replacement.cancel)
			require.NoError(t, replacement.Send(batch))
			require.False(t, second.messages[0].CurrentCapture)
			batch.Sequence = 2
			require.NoError(t, replacement.Send(batch))
			require.Equal(t, source == pipeline.SourceLiveCapture, second.messages[1].CurrentCapture)
			batch.Sequence = 1
			after, err := packetreceipt.BatchDigest(batch)
			require.NoError(t, err)
			require.Equal(t, digest, after)
		})
	}
}

func TestReliableSourceRejectsUnknownAuthorityBeforeOpeningTransport(t *testing.T) {
	for _, source := range []pipeline.SourceKind{pipeline.SourceUnknown, pipeline.SourceGRPC, pipeline.SourceKind(255)} {
		stream, err := OpenWithSource(t.Context(), nil, nil, nil, source)
		require.Error(t, err)
		require.Nil(t, stream)
	}
}
