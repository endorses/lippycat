//go:build hunter || all

package packetforwarding

import (
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRawReadinessPresenceAndInvalidCombinedEnvelopeAreAtomic(t *testing.T) {
	signer, verifier := rawAuthority(t)
	id := &data.RawPacketIdentity{SourceId: "hunter", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}
	receipt := &data.RawPacketReceipt{Identity: proto.Clone(id).(*data.RawPacketIdentity)}
	require.NoError(t, signer.Sign(receipt))
	valid := func() *data.ReliablePacketControl {
		return &data.ReliablePacketControl{ProtocolVersion: 1, Identity: proto.Clone(id).(*data.RawPacketIdentity), Receipt: proto.Clone(receipt).(*data.RawPacketReceipt), Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW}, RawLinkTypeBits: 32}
	}
	for _, variant := range []string{"control-only", "receipt-only", "combined"} {
		t.Run(variant, func(t *testing.T) {
			control := valid()
			wantFlow := data.FlowControl_FLOW_SLOW
			if variant == "control-only" {
				control.Receipt = nil
			}
			if variant == "receipt-only" {
				control.Control = nil
				wantFlow = data.FlowControl_FLOW_PAUSE
			}
			s := &Stream{ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: control}, identity: id, verifier: verifier, flow: data.FlowControl_FLOW_PAUSE}
			result, err := s.Recv()
			require.NoError(t, err)
			require.True(t, s.ready)
			require.Equal(t, wantFlow, result.FlowControl)
			require.Equal(t, wantFlow, s.flow)
			require.Equal(t, uint32(32), s.rawLinkTypeBits)
			require.Zero(t, s.acked)
		})
	}
	for name, mutate := range map[string]func(*data.ReliablePacketControl){
		"missing fields":   func(c *data.ReliablePacketControl) { c.Control, c.Receipt = nil, nil },
		"error":            func(c *data.ReliablePacketControl) { c.Control.Error = "rejected" },
		"flow":             func(c *data.ReliablePacketControl) { c.Control.FlowControl = 99 },
		"ack":              func(c *data.ReliablePacketControl) { c.Control.AckSequence = 1 },
		"version":          func(c *data.ReliablePacketControl) { c.ProtocolVersion++ },
		"identity":         func(c *data.ReliablePacketControl) { c.Identity.DestinationId = "other" },
		"width":            func(c *data.ReliablePacketControl) { c.RawLinkTypeBits = 16 },
		"unsigned receipt": func(c *data.ReliablePacketControl) { c.Receipt.Signature = nil },
		"unknown envelope": func(c *data.ReliablePacketControl) { c.ProtoReflect().SetUnknown([]byte{0x78, 0x01}) },
		"unknown control":  func(c *data.ReliablePacketControl) { c.Control.ProtoReflect().SetUnknown([]byte{0x78, 0x01}) },
	} {
		t.Run(name, func(t *testing.T) {
			control := valid()
			mutate(control)
			s := &Stream{ReliablePacketService_StreamReliablePacketsClient: &rawControlStream{control: control}, identity: id, verifier: verifier, flow: data.FlowControl_FLOW_PAUSE}
			_, err := s.Recv()
			require.Error(t, err)
			require.False(t, s.ready)
			require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
			require.Zero(t, s.rawLinkTypeBits)
			require.Zero(t, s.acked)
			require.Nil(t, s.evidenceVersions)
			require.Nil(t, s.lastBatchReceipt)
			require.Nil(t, s.lastLossReceipt)
		})
	}
}

func TestRawRestartPendingLossesRejectsPriorCoverageAndUnofferedReceipt(t *testing.T) {
	signer, verifier := rawAuthority(t)
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private", MaxRecords: 1, Policy: packetspool.DropNew}
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	for value := byte(1); value <= 2; value++ {
		_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{value}}}})
		require.NoError(t, err)
	}
	id := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
	oldLoss, err := spool.PendingLosses()
	require.NoError(t, err)
	lossReceipt := func(snapshot packetspool.LossCoverage) *data.RawPacketReceipt {
		r := &data.RawPacketReceipt{Identity: identity, LossGeneration: snapshot.Version}
		for _, coverage := range snapshot.Ranges {
			r.Losses = append(r.Losses, &data.RawPacketLossRange{First: coverage.First, Last: coverage.Last})
		}
		require.NoError(t, signer.Sign(r))
		return r
	}
	priorReceipt := lossReceipt(oldLoss)
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.Equal(t, id, spool.Identity())
	recoveredLoss, err := spool.PendingLosses()
	require.NoError(t, err)
	require.Equal(t, oldLoss, recoveredLoss)
	_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{3}}}})
	require.NoError(t, err)
	currentLoss, err := spool.PendingLosses()
	require.NoError(t, err)
	currentReceipt := lossReceipt(currentLoss)
	wire := &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: priorReceipt}}
	s := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, spool: spool, identity: identity, verifier: verifier, ready: true, rawLinkTypeBits: 32, flow: data.FlowControl_FLOW_PAUSE, changed: make(chan struct{}, 1), lossSnapshot: currentLoss,
		losses: &data.ReliablePacketMessage{LossGeneration: currentLoss.Version, Losses: currentReceipt.Losses}}
	before := spool.Status()
	_, err = s.Recv()
	require.ErrorContains(t, err, "unexpected durable raw loss receipt")
	require.Equal(t, before, spool.Status())
	require.NotNil(t, s.losses)
	// A matching loss receipt retires only its exact coverage, never the payload.
	wire.control.Receipt = currentReceipt
	_, err = s.Recv()
	require.NoError(t, err)
	require.Equal(t, 1, spool.Status().PendingRecords)
	batches, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	digest, err := packetreceipt.BatchDigest(batches[0])
	require.NoError(t, err)
	batchReceipt := &data.RawPacketReceipt{Identity: identity, Sequence: batches[0].Sequence, ContentSha256: digest}
	require.NoError(t, signer.Sign(batchReceipt))
	wire.control.Receipt = batchReceipt
	_, err = s.Recv()
	require.ErrorContains(t, err, "unexpected durable raw receipt sequence")
	require.Equal(t, 1, spool.Status().PendingRecords, "even a valid old receipt requires a current matching offer")
	require.NoError(t, s.Send(batches[0]))
	wrongReceipt := proto.Clone(batchReceipt).(*data.RawPacketReceipt)
	wrongReceipt.Identity.DestinationId = "other"
	require.NoError(t, signer.Sign(wrongReceipt))
	wire.control.Receipt = wrongReceipt
	_, err = s.Recv()
	require.Error(t, err)
	require.Equal(t, 1, spool.Status().PendingRecords)
	wire.control.Receipt = batchReceipt
	_, err = s.Recv()
	require.NoError(t, err)
	require.Zero(t, spool.Status().PendingRecords)
}
