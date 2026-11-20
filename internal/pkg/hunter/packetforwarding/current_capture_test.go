//go:build hunter || all

package packetforwarding

import (
	"io"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type recordingCaptureSend struct {
	grpc.ClientStream
	messages []*data.ReliablePacketMessage
}

func (s *recordingCaptureSend) Recv() (*data.ReliablePacketControl, error) { return nil, io.EOF }

func (s *recordingCaptureSend) Send(message *data.ReliablePacketMessage) error {
	s.messages = append(s.messages, message)
	return nil
}

func newCaptureSendFixture(t *testing.T) (*Stream, *recordingCaptureSend) {
	t.Helper()
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "processor", AckScope: "receiver", Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	owner := spool.Identity()
	raw := &recordingCaptureSend{}
	id := &data.RawPacketIdentity{SourceId: owner.SourceID, ProducerSessionId: owner.SessionID, CaptureEpoch: owner.CaptureEpoch, DestinationId: owner.DestinationID, AckScope: owner.AckScope}
	return &Stream{ReliablePacketService_StreamReliablePacketsClient: raw, identity: id, spool: spool}, raw
}

func TestConnectionBacklogIsNeverCurrentCaptureAuthority(t *testing.T) {
	stream, raw := newCaptureSendFixture(t)
	stream.backlogThrough = 2
	var retained []*data.PacketBatch
	for range 3 {
		result, err := stream.spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, ObservationDomain: 7, ObservationDomainKnown: true}}})
		require.NoError(t, err)
		retained = append(retained, result.Batch)
	}
	batch := retained[1]
	digest, err := packetreceipt.BatchDigest(batch)
	require.NoError(t, err)
	require.NoError(t, stream.Send(batch))
	require.False(t, raw.messages[0].CurrentCapture)
	batch = retained[2]
	require.NoError(t, stream.Send(batch))
	require.True(t, raw.messages[1].CurrentCapture)
	stream.backlogThrough = 3 // A replacement connection observes this pending batch.
	require.NoError(t, stream.Send(batch))
	require.False(t, raw.messages[2].CurrentCapture)
	batch = retained[1]
	after, err := packetreceipt.BatchDigest(batch)
	require.NoError(t, err)
	require.Equal(t, digest, after, "live/backlog classification must not mutate custody receipt identity or packet provenance")
}
