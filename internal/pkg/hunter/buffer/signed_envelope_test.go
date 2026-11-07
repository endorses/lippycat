//go:build hunter || all

package buffer

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"testing"
)

func TestOverflowReadRejectsAmbiguousAuthorityBeforeTypedBatchReplay(t *testing.T) {
	buffer, err := New(Config{Dir: t.TempDir(), MaxDiskBytes: 1 << 20})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, buffer.Close()) })
	signed := &management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{ProtocolVersion: 1, Revision: 1}, Signature: []byte("signature")}
	canonical, err := proto.Marshal(signed)
	require.NoError(t, err)
	input := &data.PacketBatch{HunterId: "edge", Sequence: 1, SignedCapturePolicy: append(canonical, 0x0a, 0), Packets: []*data.CapturedPacket{{Data: []byte("original")}}}
	require.NoError(t, buffer.Write(input))
	read, err := buffer.Read()
	require.Error(t, err)
	require.Nil(t, read)
}
