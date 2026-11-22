package packetqueuetelemetry

import (
	"math"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestMetadataAllowanceVersionsAndCheckedEquation(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		version                   uint32
		metadata                  *uint64
		backing, credit, reserved uint64
		valid                     bool
	}{
		{"legacy", 1, nil, 3, 2, 5, true},
		{"legacy cannot claim new population", 1, proto.Uint64(0), 3, 2, 5, false},
		{"version two absent", 2, nil, 3, 2, 5, false},
		{"version two zero", 2, proto.Uint64(0), 3, 2, 5, true},
		{"version two metadata", 2, proto.Uint64(7), 3, 2, 12, true},
		{"mismatch", 2, proto.Uint64(8), 3, 2, 12, false},
		{"first sum overflow", 2, proto.Uint64(0), math.MaxUint64, 1, 0, false},
		{"metadata overflow", 2, proto.Uint64(1), math.MaxUint64, 0, 0, false},
		{"exact maximum", 2, proto.Uint64(math.MaxUint64), 0, 0, math.MaxUint64, true},
		{"future", 99, proto.Uint64(7), 3, 2, 12, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := &data.PacketQueueTelemetry{Version: tc.version, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "pool", ReservedBytes: tc.reserved, ByteLimit: math.MaxUint64, BackingBytes: tc.backing, CreditBytes: tc.credit, MetadataBytes: tc.metadata}}
			before := proto.Clone(value)
			text := strings.Join(Lines(value), "\n")
			require.Equal(t, tc.valid, strings.Contains(text, "Forwarding reserved bytes/limit:"), text)
			if tc.valid && tc.metadata != nil {
				require.Contains(t, text, "metadata allowance")
			}
			require.True(t, proto.Equal(before, value))
		})
	}
}

func TestMetadataAllowanceKnownCloneAndPresence(t *testing.T) {
	for _, metadata := range []*uint64{nil, proto.Uint64(0), proto.Uint64(math.MaxUint64)} {
		value := &data.PacketQueueTelemetry{Version: 99, ForwardingPayload: &data.ForwardingPayloadReservation{OwnerEpoch: "future", MetadataBytes: metadata}}
		value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1})
		value.ForwardingPayload.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 2})
		copy := Clone(value)
		require.Empty(t, copy.ProtoReflect().GetUnknown())
		require.Empty(t, copy.ForwardingPayload.ProtoReflect().GetUnknown())
		require.Equal(t, value.ForwardingPayload.MetadataBytes, copy.ForwardingPayload.MetadataBytes)
		if metadata != nil {
			require.NotSame(t, metadata, copy.ForwardingPayload.MetadataBytes)
			*metadata = 7
			require.NotEqual(t, *metadata, *copy.ForwardingPayload.MetadataBytes)
		}
	}
}
