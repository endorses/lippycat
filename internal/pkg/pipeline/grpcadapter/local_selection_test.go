package grpcadapter

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestOrdinarySelectionValuesNeverAlterTransportBytes(t *testing.T) {
	envelope := &pipeline.PacketEnvelope{Data: []byte{1, 2, 3}, MatchedFilterIDs: []string{"observed"}}
	before, err := ToCapturedPacket(envelope)
	require.NoError(t, err)
	envelope.LocalSelection = &pipeline.LocalSelectionProof{SourcePolicy: [32]byte{1}, Direct: pipeline.SelectionTokenSet{"ordinary": {2}}, Owners: []pipeline.SelectionTokenSet{{"owner": {3}}}, RemoteSignalling: &pipeline.RemoteSignallingSelection{CallID: "local-only", ProcessorID: "private-owner"}, RemoteMedia: [32]byte{4}}
	after, err := ToCapturedPacket(envelope)
	require.NoError(t, err)
	a, err := proto.Marshal(before)
	require.NoError(t, err)
	b, err := proto.Marshal(after)
	require.NoError(t, err)
	require.Equal(t, a, b)
	decoded, err := FromCapturedPacket(after, pipeline.SourceProvenance{})
	require.NoError(t, err)
	require.Nil(t, decoded.LocalSelection, "transported IDs cannot reconstruct local selecting lifetimes")
}
