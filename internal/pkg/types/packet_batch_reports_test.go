package types

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestClonePacketBatchReportsPreservesPresenceAndDetaches(t *testing.T) {
	require.Nil(t, ClonePacketBatchReports(nil))
	v := &management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver", Reports: []*management.PacketBatchReport{{Stats: &data.BatchStats{TotalCaptured: 7}}}}
	v.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 0x01})
	cloned := ClonePacketBatchReports(v)
	require.Equal(t, v.ProtoReflect().GetUnknown(), cloned.ProtoReflect().GetUnknown())
	v.Reports[0].Stats.TotalCaptured = 99
	require.EqualValues(t, 7, cloned.Reports[0].Stats.TotalCaptured)
	require.NotNil(t, ClonePacketBatchReports(&management.PacketBatchReportSet{Version: 1, ReceiverId: "receiver"}))
}
