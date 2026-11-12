package packetreceipt

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestCustodyWireRejectsOfflineSidecarBeforeDecodingItsSubtree(t *testing.T) {
	for _, kind := range []protowire.Type{protowire.BytesType, protowire.VarintType, protowire.StartGroupType} {
		packet := protowire.AppendTag(nil, 19, kind)
		// Opaque child/wire deliberately lacks a valid body. Presence alone is
		// unsupported in profile0, independent of whether this child can decode.
		batch := protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), packet)
		require.ErrorIs(t, validateBatchWire(batch, len(batch)), packetwire.ErrOfflineProvenanceUnsupported)
	}
}

func TestCustodyRejectsUnsupportedProfileWithoutChangingSignedContent(t *testing.T) {
	cfg := custodyTestConfig(t)
	require.NoError(t, Initialize(cfg))
	store, err := Open(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, store.Close()) }()
	message := custodyTestMessage(1)
	legacyDigest, err := BatchDigest(message.Batch)
	require.NoError(t, err)
	sidecar := protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), nil)
	message.Batch.Packets[0].ProtoReflect().SetUnknown(sidecar)
	before, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
	require.NoError(t, err)
	digest, err := BatchDigest(message.Batch)
	require.NoError(t, err)
	require.NotEqual(t, legacyDigest, digest, "sidecar presence remains part of canonical authenticated content")
	signer, verifier := receiptAuthority(t, "central-authority")
	receipt := &data.RawPacketReceipt{Identity: proto.Clone(message.Identity).(*data.RawPacketIdentity), Sequence: 1, ContentSha256: digest}
	require.NoError(t, signer.Sign(receipt))
	checkpoint, err := os.ReadFile(filepath.Join(cfg.Directory, custodyName))
	require.NoError(t, err)
	accepted, duplicate, err := store.Accept(message)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Nil(t, accepted)
	require.False(t, duplicate)
	after, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
	require.NoError(t, err)
	require.Equal(t, before, after, "rejection never strips sidecar or unknown bytes from authenticated content")
	require.NoError(t, verifier.Verify(receipt, message.Identity, message.Batch))
	modified := new(data.PacketBatch)
	require.NoError(t, proto.Unmarshal(before, modified))
	require.NotNil(t, modified.Packets[0].OfflineProvenance)
	modified.Packets[0].OfflineProvenance.Version = 1
	changedDigest, err := BatchDigest(modified)
	require.NoError(t, err)
	require.NotEqual(t, digest, changedDigest)
	require.Error(t, verifier.Verify(receipt, message.Identity, modified), "sidecar mutation cannot reuse an authenticated receipt")
	after, err = os.ReadFile(filepath.Join(cfg.Directory, custodyName))
	require.NoError(t, err)
	require.Equal(t, checkpoint, after)
	pending, err := store.Pending(1)
	require.NoError(t, err)
	require.Empty(t, pending)
}

func TestCustodyRecoveryPreservesUnsupportedStoredProfile(t *testing.T) {
	cfg := custodyTestConfig(t)
	require.NoError(t, Initialize(cfg))
	store, err := Open(cfg)
	require.NoError(t, err)
	message := custodyTestMessage(1)
	_, _, err = store.Accept(message)
	require.NoError(t, err)
	message.Batch.Packets[0].OfflineProvenance = &data.OfflinePacketProvenance{}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(message.Batch)
	require.NoError(t, err)
	digest, err := BatchDigest(message.Batch)
	require.NoError(t, err)
	for _, session := range store.state.Sessions {
		session.Records[0].Payload = payload
		session.Records[0].Digest = hex.EncodeToString(digest)
	}
	checkpoint, err := store.encodeState(store.state)
	require.NoError(t, err)
	outcome, err := store.fs.replace(custodyName, checkpoint)
	require.NoError(t, err)
	require.Equal(t, securestore.Committed, outcome)
	require.NoError(t, store.Close())
	rejected, err := Open(cfg)
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	require.Nil(t, rejected)
	after, err := os.ReadFile(filepath.Join(cfg.Directory, custodyName))
	require.NoError(t, err)
	require.Equal(t, checkpoint, after)
}
