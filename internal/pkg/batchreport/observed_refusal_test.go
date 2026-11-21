package batchreport

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestObservedCaptureBoundaryRefusedAttemptsKnownProjection(t *testing.T) {
	for _, count := range []*uint64{nil, proto.Uint64(0), proto.Uint64(^uint64(0))} {
		input := &data.BatchStats{ObservedCaptureBoundaryRefusedAttempts: count, CounterEpoch: "sender", CountersSaturated: proto.Bool(true)}
		input.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 7})
		copy := CloneStats(input)
		require.Equal(t, count, copy.ObservedCaptureBoundaryRefusedAttempts)
		require.Empty(t, copy.ProtoReflect().GetUnknown())
		require.Equal(t, "sender", copy.CounterEpoch)
		require.True(t, copy.GetCountersSaturated())
		if count != nil {
			*copy.ObservedCaptureBoundaryRefusedAttempts = 3
			require.Equal(t, count, input.ObservedCaptureBoundaryRefusedAttempts)
			require.NotEqual(t, *count, *copy.ObservedCaptureBoundaryRefusedAttempts)
		}
	}
}
