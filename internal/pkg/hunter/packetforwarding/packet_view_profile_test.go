//go:build hunter || all

package packetforwarding

import (
	"context"
	"fmt"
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

func TestReliablePacketViewReadinessAndPostReadyChanges(t *testing.T) {
	for _, profile := range []uint32{0, 1, 2} {
		t.Run(fmt.Sprint(profile), func(t *testing.T) {
			id := &data.RawPacketIdentity{SourceId: "hunter"}
			wire := &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, PacketViewProfile: profile, Control: &data.StreamControl{}}}
			stream := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, identity: id}
			control, err := stream.Recv()
			if profile > 1 {
				require.ErrorIs(t, err, packetwire.ErrInvalidPacketViewProfile)
				require.False(t, stream.ready)
				return
			}
			require.NoError(t, err)
			require.Equal(t, profile, control.PacketViewProfile)
			require.Equal(t, profile, stream.PacketViewProfile())
			wire.control.PacketViewProfile = 0
			_, err = stream.Recv()
			require.NoError(t, err)
			wire.control.PacketViewProfile = 1
			_, err = stream.Recv()
			require.Error(t, err)
			require.Equal(t, profile, stream.PacketViewProfile())
		})
	}
	id := &data.RawPacketIdentity{SourceId: "hunter"}
	stream := &Stream{identity: id, ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, Control: &data.StreamControl{PacketViewProfile: 1}}}}
	_, err := stream.Recv()
	require.Error(t, err)
	require.False(t, stream.ready)
}
func TestPacketViewRefusalPreservesReliableCustodyAcrossReopen(t *testing.T) {
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: packetspool.Receiver, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	result, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}, CaptureLength: 1, OriginalLength: 1, PacketViewRecipe: &data.PacketViewRecipe{Version: 1}}}})
	require.NoError(t, err)
	before, err := packetreceipt.BatchDigest(result.Batch)
	require.NoError(t, err)
	id := spool.Identity()
	raw := &recordingCaptureSend{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := &Stream{ReliablePacketService_StreamReliablePacketsClient: raw, spool: spool, identity: &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}, cancel: cancel}
	_, err = stream.SendNext(ctx, func(context.Context) error { return nil }, time.Second)
	require.ErrorIs(t, err, packetwire.ErrPacketViewUnsupported)
	require.Empty(t, raw.messages)
	require.Nil(t, stream.expected)
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Zero(t, spool.Status().AckedSequence)
	require.Zero(t, spool.Status().DroppedRecords)
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(config)
	require.NoError(t, err)
	defer func() { require.NoError(t, spool.Close()) }()
	pending, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	modernSink := &recordingCaptureSend{}
	modern := &Stream{ReliablePacketService_StreamReliablePacketsClient: modernSink, identity: stream.identity, spool: spool, ready: true, packetViewProfile: 1}
	require.NoError(t, modern.Send(pending[0]))
	require.Len(t, modernSink.messages, 1)
	require.True(t, proto.Equal(pending[0], modernSink.messages[0].Batch))
	after, err := packetreceipt.BatchDigest(modernSink.messages[0].Batch)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, 1, spool.Status().PendingRecords)
}
