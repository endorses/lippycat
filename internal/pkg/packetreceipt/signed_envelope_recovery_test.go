package packetreceipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"testing"
)

func TestCustodyRecoveryDoesNotNormalizeAmbiguousOpaqueAuthority(t *testing.T) {
	cfg := custodyTestConfig(t)
	require.NoError(t, Initialize(cfg))
	store, err := Open(cfg)
	require.NoError(t, err)
	signed := &management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{ProtocolVersion: 1, Revision: 1}, Signature: []byte("signature")}
	canonical, err := proto.Marshal(signed)
	require.NoError(t, err)
	message := custodyTestMessage(1)
	_, _, err = store.Accept(message)
	require.NoError(t, err)
	// Write a correctly framed/authenticated checkpoint containing legacy raw
	// bytes, bypassing today's typed admission validation deliberately.
	message.Batch.SignedCapturePolicy = append(canonical, 0x0a, 0)
	rawBatch, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
	require.NoError(t, err)
	next := store.clone()
	for _, session := range next.Sessions {
		session.Records[0].Payload = rawBatch
		sum := sha256.Sum256(rawBatch)
		session.Records[0].Digest = hex.EncodeToString(sum[:])
	}
	plain, err := json.Marshal(next)
	require.NoError(t, err)
	encoded, err := store.protect(custodyName, plain)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(cfg.Directory, custodyName), encoded, 0600))
	store.state = next
	before, err := os.ReadFile(filepath.Join(cfg.Directory, custodyName))
	require.NoError(t, err)
	pending, err := store.Pending(1)
	require.Error(t, err)
	require.Nil(t, pending)
	require.NoError(t, store.Close())
	rejected, err := Open(cfg)
	require.Error(t, err)
	require.Nil(t, rejected)
	after, err := os.ReadFile(filepath.Join(cfg.Directory, custodyName))
	require.NoError(t, err)
	require.Equal(t, before, after)
}
