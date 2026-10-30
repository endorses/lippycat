package grpcadapter

import (
	"fmt"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestWideLinkTypeBatchRoundTripPreservesMetadataAndOwnedBuffers(t *testing.T) {
	for _, code := range []uint32{256, 276, 65535, 65536, math.MaxUint32} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			in := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", Sequence: 9, TimestampNs: 1700000000123456789,
				SignedCapturePolicy: []byte("original-policy"), Stats: &data.BatchStats{TotalCaptured: 42},
				Packets: []*data.CapturedPacket{{Data: []byte{0x45, 1, 2, 3}, LinkType: code, TimestampNs: 1700000000000000001,
					CaptureLength: 4, OriginalLength: 64, InterfaceName: "source0", InterfaceIndex: 17, ObservationDomain: 31, ObservationDomainKnown: true,
					MatchedFilterIds: []string{"direct", "inherited"}, DirectMatchedFilterIds: []string{"direct"}, InheritedMatchedFilterIds: []string{"inherited"},
					Metadata: &data.PacketMetadata{Protocol: "retained", Details: map[string]string{"source": "original"}},
					TlsKeys:  &data.TLSSessionKeys{ClientRandom: []byte{4, 5, 6}, TlsVersion: 0x0304}}}}
			before := proto.Clone(in).(*data.PacketBatch)
			envelope, err := FromPacketBatch(in)
			require.NoError(t, err)
			require.Equal(t, code, uint32(envelope.Packets[0].LinkType))
			wire, err := ToPacketBatch(envelope)
			require.NoError(t, err)
			encoded, err := proto.Marshal(wire)
			require.NoError(t, err)
			decoded := &data.PacketBatch{}
			require.NoError(t, proto.Unmarshal(encoded, decoded))
			require.True(t, proto.Equal(before, decoded), "full packet and batch metadata must survive the wire round trip")
			require.True(t, proto.Equal(before, in), "encoding must not mutate the source")

			in.Packets[0].Data[0] = 0xff
			in.Packets[0].TlsKeys.ClientRandom[0] = 0xff
			in.Packets[0].MatchedFilterIds[0] = "changed"
			in.Packets[0].Metadata.Details["source"] = "changed"
			require.Equal(t, before.Packets[0].Data, envelope.Packets[0].Data)
			require.Equal(t, before.Packets[0].TlsKeys.ClientRandom, envelope.Packets[0].TLSKeys.ClientRandom)
			require.Equal(t, before.Packets[0].MatchedFilterIds, envelope.Packets[0].MatchedFilterIDs)
			require.True(t, proto.Equal(before, wire), "wire output must own metadata and byte buffers")
			wire.Packets[0].Data[1] = 0xff
			require.Equal(t, before.Packets[0].Data, envelope.Packets[0].Data)
		})
	}
}
