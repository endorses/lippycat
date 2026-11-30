package packetreceipt

import (
	"encoding/hex"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSessionRetirementSignatureBindsContractAndCanonicalShape(t *testing.T) {
	signer, verifier := receiptAuthority(t, "central")
	id := custodyTestMessage(1).Identity
	receipt := &data.RawPacketReceipt{Identity: proto.Clone(id).(*data.RawPacketIdentity), Retired: true, SessionRetirementVersion: SessionRetirementVersion}
	require.NoError(t, signer.Sign(receipt))
	require.NoError(t, verifier.Verify(receipt, id, nil))
	downgrade := proto.Clone(receipt).(*data.RawPacketReceipt)
	downgrade.SessionRetirementVersion = 0
	require.Error(t, verifier.Verify(downgrade, id, nil), "contract downgrade changes the existing signed encoding")
	for _, change := range []func(*data.RawPacketReceipt){
		func(r *data.RawPacketReceipt) { r.SessionRetirementVersion = 2 }, func(r *data.RawPacketReceipt) { r.Retired = false }, func(r *data.RawPacketReceipt) { r.Sequence = 1 }, func(r *data.RawPacketReceipt) { r.ContentSha256 = []byte{1} }, func(r *data.RawPacketReceipt) { r.LossGeneration = 1 }, func(r *data.RawPacketReceipt) { r.Losses = []*data.RawPacketLossRange{{First: 1, Last: 1}} },
	} {
		invalid := proto.Clone(receipt).(*data.RawPacketReceipt)
		change(invalid)
		before := proto.Clone(invalid)
		require.Error(t, signer.Sign(invalid))
		require.True(t, proto.Equal(before, invalid), "invalid contract cannot mutate the receipt while signing")
		require.Error(t, verifier.Verify(invalid, id, nil))
	}
	ready := &data.RawPacketReceipt{Identity: id}
	require.NoError(t, signer.Sign(ready))
	require.NoError(t, verifier.Verify(ready, id, nil))
	legacy := &data.RawPacketReceipt{Identity: id, Retired: true}
	require.NoError(t, signer.Sign(legacy))
	require.NoError(t, verifier.Verify(legacy, id, nil))
	upgraded := proto.Clone(legacy).(*data.RawPacketReceipt)
	upgraded.SessionRetirementVersion = 1
	require.Error(t, verifier.Verify(upgraded, id, nil), "legacy signature cannot be relabeled as the new contract")
}

func TestSessionRetirementVersionZeroPreservesSigningBytes(t *testing.T) {
	receipt := &data.RawPacketReceipt{ProtocolVersion: 1, Identity: &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}, Sequence: 7, ContentSha256: []byte{1, 2, 3}, AuthorityId: "authority", Signature: []byte("excluded")}
	// Fixed v1 legacy wire fixture, before the optional retirement contract field.
	wire, err := hex.DecodeString("080112280a0465646765120773657373696f6e1a0565706f6368220763656e7472616c2a0763656e7472616c180722030102034209617574686f72697479")
	require.NoError(t, err)
	actual, err := receiptBytes(receipt)
	require.NoError(t, err)
	require.Equal(t, append([]byte("lippycat/raw-packet-receipt/v1\x00"), wire...), actual)
	explicitZero := proto.Clone(receipt).(*data.RawPacketReceipt)
	explicitZero.SessionRetirementVersion = 0
	zero, err := receiptBytes(explicitZero)
	require.NoError(t, err)
	require.Equal(t, actual, zero)
}

func TestSessionRetirementSelectionIsClosed(t *testing.T) {
	for _, tc := range []struct {
		offer, selected uint32
		valid           bool
	}{{0, 0, true}, {1, 0, true}, {1, 1, true}, {0, 1, false}, {2, 0, false}, {1, 2, false}} {
		err := ValidateSessionRetirementSelection(tc.offer, tc.selected)
		if tc.valid {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
	message := custodyTestMessage(1)
	message.Batch = nil
	message.RetireSession = true
	require.True(t, canonicalRetirement(message))
	message.SessionRetirementVersion = 1
	require.False(t, canonicalRetirement(message), "retirement controls cannot renegotiate")
	message.SessionRetirementVersion = 0
	message.OfflineProvenanceVersion = 1
	require.False(t, canonicalRetirement(message), "retirement cannot negotiate physical provenance")
	require.Error(t, ValidateIngressShape(message))
	message.OfflineProvenanceVersion = 0
	message.FragmentOriginalsVersion = 1
	require.False(t, canonicalRetirement(message), "retirement cannot negotiate fragment originals")
	require.Error(t, ValidateIngressShape(message))
	message.FragmentOriginalsVersion = 0
	message.FragmentViewRecipeVersion = 1
	require.False(t, canonicalRetirement(message), "retirement cannot negotiate a fragment view recipe")
	require.Error(t, ValidateIngressShape(message))
}
