package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func TestPacketQueueTelemetryRoundTripDetachesKnownDiagnosticFields(t *testing.T) {
	v := &data.PacketQueueTelemetry{Version: 2, Capture: &data.CapturePacketQueues{OwnerEpoch: "capture", RegularCapacity: 1}, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "pool", ReservedBytes: 8, BackingBytes: 3, CreditBytes: 5}}
	v.ProtoReflect().SetUnknown([]byte{0xa0, 6, 1})
	v.Capture.ProtoReflect().SetUnknown([]byte{0xa0, 6, 1})
	in := &data.PacketBatch{Stats: &data.BatchStats{PacketQueues: v}}
	domain, err := FromPacketBatch(in)
	require.NoError(t, err)
	out, err := ToPacketBatch(domain)
	require.NoError(t, err)
	require.EqualValues(t, 2, out.Stats.PacketQueues.Version)
	require.Empty(t, out.Stats.PacketQueues.ProtoReflect().GetUnknown())
	require.Empty(t, out.Stats.PacketQueues.Capture.ProtoReflect().GetUnknown())
	out.Stats.PacketQueues.Capture.RegularCapacity = 99
	require.EqualValues(t, 1, in.Stats.PacketQueues.Capture.RegularCapacity)
	require.EqualValues(t, 1, domain.Stats.PacketQueues.Capture.RegularCapacity)
	require.NotEmpty(t, in.Stats.PacketQueues.ProtoReflect().GetUnknown(), "original wire batch remains unchanged")
}
