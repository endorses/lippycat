//go:build hunter || all

package packetforwarding

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRepeatedLossReceiptDoesNotConfirmNewerLoss(t *testing.T) {
	signer, verifier := rawAuthority(t)
	now := time.Now()
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private", MaxRecords: 1, Policy: packetspool.DropNew, Clock: func() time.Time { return now }}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	enqueue := func(value byte) {
		t.Helper()
		_, err := spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{value}}}})
		require.NoError(t, err)
	}
	enqueue(1)
	enqueue(2) // Drop-new creates exact loss while the first record is retained.
	id := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
	wire := &rawControlStream{}
	s := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, spool: spool, identity: identity, verifier: verifier, ready: true, flow: data.FlowControl_FLOW_PAUSE, changed: make(chan struct{}, 1)}
	setPending := func() *data.RawPacketReceipt {
		t.Helper()
		snapshot, err := spool.PendingLosses()
		require.NoError(t, err)
		message := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: identity, LossGeneration: snapshot.Version}
		for _, loss := range snapshot.Ranges {
			message.Losses = append(message.Losses, &data.RawPacketLossRange{First: loss.First, Last: loss.Last})
		}
		s.losses, s.lossSnapshot = message, snapshot
		receipt := &data.RawPacketReceipt{Identity: identity, LossGeneration: message.LossGeneration, Losses: message.Losses}
		require.NoError(t, signer.Sign(receipt))
		return receipt
	}
	first := setPending()
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: first}
	_, err = s.Recv()
	require.NoError(t, err)
	<-s.changed // Only the first commit should notify its waiter.
	enqueue(3)
	newReceipt := setPending()
	require.Greater(t, newReceipt.LossGeneration, first.LossGeneration)
	before := spool.Status()
	_, err = s.Recv() // Processor repeats the old receipt during the new offer.
	require.NoError(t, err)
	require.Equal(t, before, spool.Status())
	require.Equal(t, first.LossGeneration, s.lossAcked)
	require.NotNil(t, s.losses)
	require.Equal(t, newReceipt.LossGeneration, s.losses.LossGeneration)
	require.Empty(t, s.changed)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
	// The cache owns its copy even if a transport/test caller reuses a message.
	first.Signature[0] ^= 1
	wire.control.Receipt = proto.Clone(first).(*data.RawPacketReceipt)
	_, err = s.Recv()
	require.Error(t, err)
	require.Equal(t, before, spool.Status())
	wire.control.Receipt = newReceipt
	_, err = s.Recv()
	require.NoError(t, err)
	require.Equal(t, newReceipt.LossGeneration, s.lossAcked)
	remaining, err := spool.PendingLosses()
	require.NoError(t, err)
	require.Empty(t, remaining.Ranges)
	require.Equal(t, 1, spool.Status().PendingRecords)
}
