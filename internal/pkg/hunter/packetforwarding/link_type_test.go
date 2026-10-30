//go:build hunter || all

package packetforwarding

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestWideLinkSendFailurePreservesDurableBatchAcrossReopen(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: packetspool.Receiver, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	result, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}, {LinkType: 276, Data: []byte{2}}}})
	require.NoError(t, err)
	require.True(t, result.Stored)
	before, err := proto.MarshalOptions{Deterministic: true}.Marshal(result.Batch)
	require.NoError(t, err)
	id := spool.Identity()
	raw := &recordingCaptureSend{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := &Stream{ReliablePacketService_StreamReliablePacketsClient: raw, spool: spool, identity: &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}, cancel: cancel}
	forwarded, err := stream.SendNext(ctx, func(context.Context) error { return nil }, time.Second)
	require.ErrorIs(t, err, packetwire.ErrWideLinkTypeUnsupported)
	require.Zero(t, forwarded)
	require.Empty(t, raw.messages, "reject the complete mixed batch before any frame reaches the peer")
	require.Nil(t, stream.expected, "rejected work must not establish receipt authority")
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Zero(t, spool.Status().AckedSequence)
	require.Zero(t, spool.Status().PendingLosses)
	require.Zero(t, spool.Status().DroppedRecords)
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(config)
	require.NoError(t, err)
	require.Equal(t, id, spool.Identity())
	pending, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	after, err := proto.MarshalOptions{Deterministic: true}.Marshal(pending[0])
	require.NoError(t, err)
	require.Equal(t, before, after, "receipt-bound protobuf bytes and wide link identity must survive refusal and recovery")
	oldDigest, err := packetreceipt.BatchDigest(pending[0])
	require.NoError(t, err)
	modernSink := &recordingCaptureSend{}
	modern := &Stream{ReliablePacketService_StreamReliablePacketsClient: modernSink, identity: stream.identity, spool: spool, ready: true, rawLinkTypeBits: 32}
	require.NoError(t, modern.Send(pending[0]))
	require.Len(t, modernSink.messages, 1)
	require.Same(t, pending[0], modernSink.messages[0].Batch)
	newDigest, err := packetreceipt.BatchDigest(modernSink.messages[0].Batch)
	require.NoError(t, err)
	require.Equal(t, oldDigest, newDigest)
	require.Equal(t, 1, spool.Status().PendingRecords, "sending without a signed receipt does not transfer custody")
}
