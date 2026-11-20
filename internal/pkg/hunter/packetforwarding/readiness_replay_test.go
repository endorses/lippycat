//go:build hunter || all

package packetforwarding

import (
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Legacy readiness authenticates the durable identity, not the connection
// attempt. Replaying its exact bytes is valid compatibility behavior, but must
// never serve as fresh authority for clearing a later destination block.
func TestLegacySignedReadinessReplayDoesNotClearDestinationBlock(t *testing.T) {
	signer, verifier := rawAuthority(t)
	cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "authority", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained")}}})
	require.NoError(t, err)
	owner := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: owner.SourceID, ProducerSessionId: owner.SessionID, CaptureEpoch: owner.CaptureEpoch, DestinationId: owner.DestinationID, AckScope: owner.AckScope}
	ready := &data.RawPacketReceipt{Identity: proto.Clone(identity).(*data.RawPacketIdentity)}
	require.NoError(t, signer.Sign(ready))
	encoded, err := proto.Marshal(ready)
	require.NoError(t, err)
	first := &Stream{ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: ready}}, identity: identity, verifier: verifier, spool: spool}
	_, err = first.Recv()
	require.NoError(t, err)
	require.True(t, first.ready)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := spool.Status().DestinationAccess
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(cfg)
	require.NoError(t, err)
	require.Equal(t, owner, spool.Identity())
	replayed := new(data.RawPacketReceipt)
	require.NoError(t, proto.Unmarshal(encoded, replayed))
	require.NoError(t, verifier.Verify(replayed, identity, nil), "same full durable identity still validates the old signature")
	second := &Stream{ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: replayed}}, identity: identity, verifier: verifier, spool: spool}
	_, err = second.Recv()
	require.NoError(t, err)
	require.True(t, second.ready, "transport compatibility is separate from fresh authorization")
	require.Equal(t, blocked, spool.Status().DestinationAccess)
	require.ErrorIs(t, spool.AuthorizePayload(identity), packetspool.ErrDestinationBlocked)
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Zero(t, spool.Status().AckedSequence)
}
