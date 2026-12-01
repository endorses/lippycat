package packetreceipt

import (
	"crypto/ed25519"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestOfflineTCPReadinessSignatureBindsExactVersion(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	signer := &Signer{authority: "central", key: key}
	verifier := &Verifier{authority: "central", key: key.Public()}
	identity := custodyTestMessage(1).Identity
	const v2 = packetwire.OfflineTCPFragmentOriginalsVersion
	ready := &data.RawPacketReceipt{Identity: identity, OfflineTcpOriginalsVersion: v2}
	require.NoError(t, signer.Sign(ready))
	require.NoError(t, verifier.Verify(ready, identity, nil))
	v1 := proto.CloneOf(ready)
	v1.OfflineTcpOriginalsVersion = 0
	require.ErrorContains(t, verifier.Verify(v1, identity, nil), "signature rejected")
	require.NoError(t, signer.Sign(v1))
	require.NoError(t, verifier.Verify(v1, identity, nil))
	v1.OfflineTcpOriginalsVersion = v2
	require.ErrorContains(t, verifier.Verify(v1, identity, nil), "signature rejected")

	encoded, err := proto.Marshal(ready)
	require.NoError(t, err)
	descriptor := ready.ProtoReflect().Descriptor()
	require.NoError(t, signedwire.Validate(encoded, descriptor))
	encoded = protowire.AppendVarint(protowire.AppendTag(encoded, 11, protowire.VarintType), uint64(v2))
	require.Error(t, signedwire.Validate(encoded, descriptor), "a duplicate signed version cannot be merged before verification")
}

func TestOfflineTCPReadinessVersionCannotSignCustodyOrRetirement(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	signer := &Signer{authority: "central", key: key}
	verifier := &Verifier{authority: "central", key: key.Public()}
	identity := custodyTestMessage(1).Identity
	base := &data.RawPacketReceipt{
		Identity: identity, AuthorityId: signer.authority, ProtocolVersion: ProtocolVersion,
		OfflineTcpOriginalsVersion: packetwire.OfflineTCPFragmentOriginalsVersion,
	}
	for _, test := range []struct {
		name   string
		mutate func(*data.RawPacketReceipt)
	}{
		{"v1 selector", func(r *data.RawPacketReceipt) { r.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion }},
		{"future selector", func(r *data.RawPacketReceipt) { r.OfflineTcpOriginalsVersion++ }},
		{"sequence", func(r *data.RawPacketReceipt) { r.Sequence = 1 }},
		{"digest", func(r *data.RawPacketReceipt) { r.ContentSha256 = make([]byte, 32) }},
		{"loss generation", func(r *data.RawPacketReceipt) { r.LossGeneration = 1 }},
		{"loss ranges", func(r *data.RawPacketReceipt) { r.Losses = []*data.RawPacketLossRange{{First: 1, Last: 1}} }},
		{"legacy retirement", func(r *data.RawPacketReceipt) { r.Retired = true }},
		{"versioned retirement", func(r *data.RawPacketReceipt) { r.Retired, r.SessionRetirementVersion = true, SessionRetirementVersion }},
	} {
		t.Run(test.name, func(t *testing.T) {
			receipt := proto.CloneOf(base)
			test.mutate(receipt)
			before := proto.CloneOf(receipt)
			require.Error(t, signer.Sign(receipt))
			require.True(t, proto.Equal(before, receipt))
			encoded, err := receiptBytes(receipt)
			require.NoError(t, err)
			receipt.Signature = ed25519.Sign(key, encoded)
			require.Error(t, verifier.Verify(receipt, identity, nil), "an authentic signature does not authorize an invalid shape")
		})
	}
}
