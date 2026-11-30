//go:build hunter || all

package packetforwarding

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type rawRegistrationPeer struct {
	captureSourceClient
	control           *data.ReliablePacketControl
	confirm, received bool
	headerReads       int
}

func (s *rawRegistrationPeer) RecvMsg(msg any) error {
	proto.Merge(msg.(*data.ReliablePacketControl), s.control)
	s.received = true
	return nil
}

func (s *rawRegistrationPeer) Header() (metadata.MD, error) {
	s.headerReads++
	if !s.received {
		return nil, errors.New("read registration headers before receiving readiness")
	}
	if !s.confirm {
		return nil, nil
	}
	md, _ := metadata.FromOutgoingContext(s.ctx)
	return streamregistration.Packet.Confirmation(metadata.NewIncomingContext(s.ctx, md)), nil
}

type rawRegistrationConn struct {
	grpc.ClientConnInterface
	current []byte
	peer    *rawRegistrationPeer
}

func (c rawRegistrationConn) NewStream(ctx context.Context, _ *grpc.StreamDesc, _ string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	md, _ := metadata.FromOutgoingContext(ctx)
	if err := streamregistration.Packet.ValidateOpen(metadata.NewIncomingContext(ctx, md), c.current); err != nil {
		return nil, err
	}
	c.peer.ctx = ctx
	return c.peer, nil
}

func TestReliableRegistrationGatesReadinessAndRetainedPackets(t *testing.T) {
	signer, verifier := rawAuthority(t)
	current := bytes.Repeat([]byte{8}, streamregistration.GenerationSize)
	stale := bytes.Repeat([]byte{7}, streamregistration.GenerationSize)
	for _, tc := range []struct {
		name             string
		sender, receiver []byte
		confirm          bool
	}{
		{"confirmed", current, current, true},
		{"missing confirmation", current, current, false},
		{"superseded registration", stale, current, true},
		{"legacy", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "authority", AckScope: packetspool.Central, Protection: packetspool.Private}
			require.NoError(t, packetspool.Initialize(cfg))
			spool, err := packetspool.Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			id := spool.Identity()
			batch := &data.PacketBatch{HunterId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{{Data: []byte{1}}}}
			_, err = spool.Enqueue(batch)
			require.NoError(t, err)
			identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
			ready := &data.RawPacketReceipt{Identity: identity}
			require.NoError(t, signer.Sign(ready))
			peer := &rawRegistrationPeer{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: ready}, confirm: tc.confirm}
			ctx := streamregistration.Packet.WithGeneration(t.Context(), tc.sender)
			stream, err := Open(ctx, rawRegistrationConn{current: tc.receiver, peer: peer}, spool, verifier)
			if !bytes.Equal(tc.sender, tc.receiver) {
				require.Equal(t, codes.Aborted, status.Code(err))
				require.Empty(t, peer.messages)
				require.Equal(t, 1, spool.Status().PendingRecords)
				return
			}
			require.NoError(t, err)
			t.Cleanup(stream.cancel)
			require.NoError(t, stream.Send(&data.PacketBatch{HunterId: id.SourceID}))
			if tc.sender != nil {
				require.ErrorIs(t, stream.Send(batch), errRegistrationNotReady)
				_, err = stream.SendNext(t.Context(), nil, time.Second)
				require.ErrorIs(t, err, errRegistrationNotReady)
			}
			_, err = stream.Recv()
			if tc.sender != nil && !tc.confirm {
				require.ErrorContains(t, err, "confirmation")
				peer.confirm = true
				_, err = stream.Recv()
				require.ErrorContains(t, err, "confirmation")
				require.False(t, stream.ready)
				require.ErrorIs(t, stream.Send(batch), errRegistrationNotReady)
				require.Len(t, peer.messages, 1)
				require.Nil(t, peer.messages[0].Batch)
			} else {
				require.NoError(t, err)
				require.True(t, stream.ready)
				require.NoError(t, stream.Send(batch))
				require.Len(t, peer.messages, 2)
			}
			if tc.sender == nil {
				require.Zero(t, peer.headerReads)
			} else {
				require.Equal(t, 1, peer.headerReads)
			}
			require.Equal(t, 1, spool.Status().PendingRecords)
			require.Zero(t, spool.Status().AckedSequence)
		})
	}
}
