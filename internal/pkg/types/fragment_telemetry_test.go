package types

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCloneHunterFragmentTelemetryPreservesAvailabilityAndFutureFields(t *testing.T) {
	require.Nil(t, CloneFragmentTelemetry(nil))
	value := &management.FragmentTelemetry{CaptureEpoch: "capture", Ipv4: &management.IPv4FragmentTelemetry{RejectionReasons: &management.FragmentRejectionReasons{Malformed: 7}}}
	value.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x07})
	input := []HunterInfo{{ID: "legacy"}, {ID: "edge", Fragments: value}}
	got := CloneHunterTelemetrySnapshots(input)
	require.Nil(t, got[0].Fragments)
	require.True(t, proto.Equal(value, got[1].Fragments))
	value.Ipv4.RejectionReasons.Malformed = 99
	require.EqualValues(t, 7, got[1].Fragments.Ipv4.RejectionReasons.Malformed)
	got[1].Fragments.ProtoReflect().SetUnknown(nil)
	require.NotEmpty(t, value.ProtoReflect().GetUnknown())
}
