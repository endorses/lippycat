package source

import (
	"crypto/rand"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPacketQueueTelemetryNativeOwnersAndPublication(t *testing.T) {
	s := payloadSource(t, 64)
	before := s.Stats().PacketQueues
	require.Nil(t, before.Capture)
	require.NotEmpty(t, before.ForwardingPayload.OwnerEpoch)
	require.NotEmpty(t, before.BatchQueue.OwnerEpoch)
	first, err := s.newPacketBuffer()
	require.NoError(t, err)
	s.packetBuffer.Store(first)
	initial := s.Stats().PacketQueues
	require.NotEmpty(t, initial.Capture.OwnerEpoch)
	require.NotEmpty(t, initial.InputPayload.OwnerEpoch)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("12345678")}, nil, nil, nil)
	batch := <-s.Batches()
	require.NotNil(t, batch.Stats.PacketQueues)
	require.Equal(t, initial.Capture.OwnerEpoch, batch.Stats.PacketQueues.Capture.OwnerEpoch)
	require.Equal(t, batch.Stats.CaptureBufferRegularCapacity, batch.Stats.PacketQueues.Capture.RegularCapacity)
	require.EqualValues(t, 8, batch.Stats.PacketQueues.ForwardingPayload.BackingBytes)
	require.EqualValues(t, 8, s.Stats().PacketQueues.ForwardingPayload.BackingBytes, "dequeued processing still owns its lease")
	first.Close()
	second, err := s.newPacketBuffer()
	require.NoError(t, err)
	defer second.Close()
	s.replacePacketBuffer(first, second)
	replaced := s.Stats().PacketQueues
	require.NotEqual(t, initial.Capture.OwnerEpoch, replaced.Capture.OwnerEpoch)
	require.NotEqual(t, initial.InputPayload.OwnerEpoch, replaced.InputPayload.OwnerEpoch)
	require.Equal(t, initial.ForwardingPayload.OwnerEpoch, replaced.ForwardingPayload.OwnerEpoch)
	require.Equal(t, initial.BatchQueue.OwnerEpoch, replaced.BatchQueue.OwnerEpoch)
	batch.RunAfterProcess()
	require.Zero(t, s.Stats().PacketQueues.ForwardingPayload.ReservedBytes)
	// A real unbuffered channel is available with exact zero capacity; its
	// constructor lifetime is independent of the capture/pool owners.
	s.batches = make(chan *PacketBatch)
	s.batchQueueEpoch = rand.Text()
	zero := s.Stats().PacketQueues.BatchQueue
	require.NotNil(t, zero)
	require.Zero(t, zero.Capacity)
	require.NotEqual(t, initial.BatchQueue.OwnerEpoch, zero.OwnerEpoch)
}

func TestPacketQueueTelemetrySourceProjectionPreservesOriginalCustodyBytes(t *testing.T) {
	q := &data.PacketQueueTelemetry{Version: 99, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "future-pool", ReservedBytes: 8, BackingBytes: 8}}
	q.ProtoReflect().SetUnknown([]byte{0xa0, 6, 1})
	q.ForwardingPayload.ProtoReflect().SetUnknown([]byte{0xa0, 6, 2})
	original := &data.PacketBatch{HunterId: "edge", Sequence: 1, TimestampNs: 123, Stats: &data.BatchStats{CounterEpoch: "source", PacketQueues: q}}
	original.Stats.ProtoReflect().SetUnknown([]byte{0xa0, 6, 3})
	before, err := proto.MarshalOptions{Deterministic: true}.Marshal(original)
	require.NoError(t, err)
	digest, err := packetreceipt.BatchDigest(original)
	require.NoError(t, err)
	projected, err := FromProtoBatchE(original)
	require.NoError(t, err)
	require.Empty(t, projected.Stats.PacketQueues.ProtoReflect().GetUnknown())
	require.Empty(t, projected.Stats.PacketQueues.ForwardingPayload.ProtoReflect().GetUnknown())
	require.NotEmpty(t, projected.Stats.ProtoReflect().GetUnknown(), "other established Stats semantics remain unchanged")
	projected.Stats.PacketQueues.ForwardingPayload.BackingBytes = 99
	after, err := proto.MarshalOptions{Deterministic: true}.Marshal(original)
	require.NoError(t, err)
	require.Equal(t, before, after)
	afterDigest, err := packetreceipt.BatchDigest(original)
	require.NoError(t, err)
	require.Equal(t, digest, afterDigest)
}
