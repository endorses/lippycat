package grpcadapter

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestMetadataReservationPrecedesEncodingAndSurvivesUntilQueueRelease(t *testing.T) {
	metadata := &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "retention-test", Method: "INVITE"}}
	owner := sipretention.New(uint64(proto.Size(metadata)-1), 4096)
	lease, err := ReserveMetadata(owner, metadata)
	require.ErrorIs(t, err, sipretention.ErrPayloadFull)
	require.Nil(t, lease)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	owner = sipretention.New(4096, 4096)
	lease, err = ReserveMetadata(owner, metadata)
	require.NoError(t, err)
	normalized, err := MetadataFromProto(metadata)
	require.NoError(t, err)
	called := 0
	envelope := &pipeline.PacketEnvelope{Metadata: normalized, SIPRetention: lease, ReleaseSIPResult: func() { called++ }}
	require.EqualValues(t, len(normalized.Payload), owner.Snapshot().PayloadBytes)
	envelope.ReleaseForwardingPayload()
	envelope.ReleaseForwardingPayload()
	require.Equal(t, 1, called)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
}
