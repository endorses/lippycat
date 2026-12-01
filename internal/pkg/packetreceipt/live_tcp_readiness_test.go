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

func TestLiveTCPReadinessSignatureBindsExactExclusiveVersion(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	signer := &Signer{authority: "central", key: key}
	verifier := &Verifier{authority: "central", key: key.Public()}
	identity := custodyTestMessage(1).Identity
	const version = packetwire.LiveTCPFragmentOriginalsVersion
	ready := &data.RawPacketReceipt{Identity: identity, LiveTcpOriginalsVersion: version}
	require.NoError(t, signer.Sign(ready))
	require.NoError(t, verifier.Verify(ready, identity, nil))
	liveBytes, err := receiptBytes(ready)
	require.NoError(t, err)
	legacy := proto.CloneOf(ready)
	legacy.LiveTcpOriginalsVersion = 0
	legacyBytes, err := receiptBytes(legacy)
	require.NoError(t, err)
	want := protowire.AppendVarint(protowire.AppendTag(legacyBytes, 12, protowire.VarintType), uint64(version))
	require.Equal(t, want, liveBytes)
	require.ErrorContains(t, verifier.Verify(legacy, identity, nil), "signature rejected")
	require.NoError(t, signer.Sign(legacy))
	require.NoError(t, verifier.Verify(legacy, identity, nil))
	legacy.LiveTcpOriginalsVersion = version
	require.ErrorContains(t, verifier.Verify(legacy, identity, nil), "signature rejected")
	for _, test := range []struct {
		name   string
		mutate func(*data.RawPacketReceipt)
	}{
		{"finite and live selectors", func(r *data.RawPacketReceipt) {
			r.OfflineTcpOriginalsVersion = packetwire.OfflineTCPFragmentOriginalsVersion
		}},
		{"v1 selector", func(r *data.RawPacketReceipt) { r.LiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion }},
		{"future selector", func(r *data.RawPacketReceipt) { r.LiveTcpOriginalsVersion++ }},
		{"data receipt", func(r *data.RawPacketReceipt) { r.Sequence, r.ContentSha256 = 1, make([]byte, 32) }},
		{"loss receipt", func(r *data.RawPacketReceipt) { r.LossGeneration = 1 }},
		{"retirement receipt", func(r *data.RawPacketReceipt) { r.Retired, r.SessionRetirementVersion = true, SessionRetirementVersion }},
	} {
		t.Run(test.name, func(t *testing.T) {
			bad := proto.CloneOf(ready)
			test.mutate(bad)
			before := proto.CloneOf(bad)
			require.Error(t, signer.Sign(bad))
			require.True(t, proto.Equal(before, bad))
			payload, err := receiptBytes(bad)
			require.NoError(t, err)
			bad.Signature = ed25519.Sign(key, payload)
			require.Error(t, verifier.Verify(bad, identity, nil))
		})
	}
	encoded, err := proto.Marshal(ready)
	require.NoError(t, err)
	descriptor := ready.ProtoReflect().Descriptor()
	require.NoError(t, signedwire.Validate(encoded, descriptor))
	encoded = protowire.AppendVarint(protowire.AppendTag(encoded, 12, protowire.VarintType), uint64(version))
	require.Error(t, signedwire.Validate(encoded, descriptor))
}
