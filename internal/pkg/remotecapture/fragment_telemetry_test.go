package remotecapture

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestHunterConversionOwnsOptionalFragmentSnapshot(t *testing.T) {
	client := &Client{addr: "owner"}
	for _, stats := range []*management.HunterStats{nil, {}, {Fragments: &management.FragmentTelemetry{}}, {Fragments: &management.FragmentTelemetry{CaptureEpoch: "capture", Mode: "offline_final", Ipv6: &management.IPv6FragmentTelemetry{ObservedFragments: 7, RejectionReasons: &management.FragmentRejectionReasons{Invalidated: 3}}}}} {
		wire := &management.ConnectedHunter{Stats: stats}
		got := client.convertToHunterInfo(wire)
		require.True(t, proto.Equal(wire.GetStats().GetFragments(), got.Fragments))
		if stats != nil && stats.Fragments != nil {
			require.NotSame(t, stats.Fragments, got.Fragments)
			if stats.Fragments.Ipv6 != nil {
				stats.Fragments.Ipv6.RejectionReasons.Invalidated = 99
				require.EqualValues(t, 3, got.Fragments.Ipv6.RejectionReasons.Invalidated)
			}
		} else {
			require.Nil(t, got.Fragments)
		}
	}
}
