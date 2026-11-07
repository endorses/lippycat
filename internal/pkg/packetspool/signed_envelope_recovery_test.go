package packetspool

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryPreservesButRejectsAmbiguousOpaqueSignedPolicy(t *testing.T) {
	cfg := testConfig(t)
	spool := createSpool(t, cfg)
	signed := &management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{ProtocolVersion: 1, Revision: 1}, Signature: []byte("signature")}
	canonical, err := proto.Marshal(signed)
	require.NoError(t, err)
	alias := append(append([]byte(nil), canonical...), 0x0a, 0)
	baseline := new(management.SignedPolicySnapshot)
	require.NoError(t, proto.Unmarshal(alias, baseline))
	require.True(t, proto.Equal(signed, baseline))
	original := packet("original")
	original.SignedCapturePolicy = alias
	stored, err := spool.Enqueue(original)
	require.NoError(t, err)
	require.True(t, stored.Stored)
	name := filepath.Join(cfg.Directory, recordName(stored.Sequence))
	before, err := os.ReadFile(name)
	require.NoError(t, err)
	batches, err := spool.BatchesAfter(0, 1)
	require.Error(t, err)
	require.Nil(t, batches)
	require.True(t, spool.Contains(stored.Sequence))
	require.NoError(t, spool.Close())
	rejected, err := Open(cfg)
	require.Error(t, err)
	require.Nil(t, rejected)
	after, err := os.ReadFile(name)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
