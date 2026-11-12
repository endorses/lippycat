package grpcadapter

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestExplicitOfflineBatchRejectsUnknownPacketShadowBeforeConversion(t *testing.T) {
	at := time.Unix(10, 123)
	packet, err := ToCapturedPacketWithOfflineProvenance(offlineProvenanceEnvelope(t, at, at, false, false))
	require.NoError(t, err)
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	// A manually supplied unknown field can shadow a known repeated packet
	// field during later marshaling. It must not escape the typed conversion.
	hidden := protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), nil)
	batch.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), hidden))
	before := proto.Clone(batch)
	decoded, err := FromPacketBatchWithOfflineProvenance(batch)
	require.Error(t, err)
	require.Nil(t, decoded)
	require.True(t, proto.Equal(before, batch))
}
