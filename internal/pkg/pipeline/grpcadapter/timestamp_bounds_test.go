package grpcadapter

import (
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestCaptureTimestampWireBounds(t *testing.T) {
	minimum := time.Unix(0, math.MinInt64)
	maximum := time.Unix(0, math.MaxInt64)
	for _, kind := range []pipeline.SourceKind{pipeline.SourceLiveCapture, pipeline.SourcePCAPReplay} {
		for _, tc := range []struct {
			name  string
			at    time.Time
			valid bool
		}{
			{"epoch", time.Unix(0, 0), true},
			{"before epoch", time.Unix(-1, 123), true},
			{"minimum", minimum, true},
			{"maximum", maximum, true},
			{"below minimum", minimum.Add(-time.Nanosecond), false},
			{"above maximum", maximum.Add(time.Nanosecond), false},
			{"wide positive", time.Unix(1<<40, 123), false},
			{"wide negative", time.Unix(-1<<40, 123), false},
			{"go zero", time.Time{}, kind != pipeline.SourcePCAPReplay},
		} {
			t.Run(fmt.Sprintf("%d/%s", kind, tc.name), func(t *testing.T) {
				env := &pipeline.PacketEnvelope{CaptureTime: tc.at, Source: pipeline.SourceProvenance{Kind: kind}, Data: []byte{1, 2}}
				wire, err := ToCapturedPacket(env)
				if !tc.valid {
					require.ErrorContains(t, err, "capture timestamp")
					require.ErrorContains(t, err, "signed nanosecond wire range")
					require.Nil(t, wire)
					return
				}
				require.NoError(t, err)
				if tc.at.IsZero() {
					require.Zero(t, wire.TimestampNs, "legacy live missing capture time stays a sentinel")
				} else {
					require.Equal(t, tc.at.UnixNano(), wire.TimestampNs)
					roundTrip, err := FromCapturedPacket(wire, env.Source)
					require.NoError(t, err)
					require.True(t, tc.at.Equal(roundTrip.CaptureTime))
				}
			})
		}
	}
}

func TestBatchTimestampWireBoundsAndCaptureErrorPropagation(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0), time.Unix(0, math.MinInt64), time.Unix(0, math.MaxInt64)} {
		wire, err := ToPacketBatch(&pipeline.PacketBatch{CreatedAt: at})
		require.NoError(t, err)
		if at.IsZero() {
			require.Zero(t, wire.TimestampNs)
		} else {
			require.Equal(t, at.UnixNano(), wire.TimestampNs)
		}
	}
	for _, at := range []time.Time{time.Unix(1<<40, 0), time.Unix(0, math.MaxInt64).Add(time.Nanosecond)} {
		wire, err := ToPacketBatch(&pipeline.PacketBatch{CreatedAt: at})
		require.Nil(t, wire)
		require.ErrorContains(t, err, "batch creation timestamp")
	}
	wire, err := ToPacketBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{CaptureTime: time.Unix(1<<40, 123), Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay}}}})
	require.Nil(t, wire, "no partially converted batch escapes on unsupported capture time")
	require.ErrorContains(t, err, "convert envelope 0: encode capture timestamp")
}
