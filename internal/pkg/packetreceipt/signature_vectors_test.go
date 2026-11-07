package packetreceipt

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCanonicalReceiptSignatureVector(t *testing.T) {
	encoded, err := os.ReadFile("testdata/signature_vectors.json")
	require.NoError(t, err)
	var vectors []struct {
		Name      string
		Unsigned  string `json:"unsigned_hex"`
		Input     string `json:"input_hex"`
		Signature string `json:"signature_hex"`
	}
	require.NoError(t, json.Unmarshal(encoded, &vectors))
	require.Len(t, vectors, 1)
	f := vectors[0]
	decode := func(s string) []byte { b, e := hex.DecodeString(s); require.NoError(t, e); return b }
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	r := &data.RawPacketReceipt{}
	require.NoError(t, proto.Unmarshal(decode(f.Unsigned), r))
	r.Signature = decode(f.Signature)
	input, err := receiptBytes(r)
	require.NoError(t, err)
	require.Equal(t, decode(f.Input), input)
	verifier := &Verifier{authority: "authority", key: key.Public()}
	require.NoError(t, verifier.Verify(r, r.Identity, nil))
	signer := &Signer{authority: "authority", key: key}
	require.NoError(t, signer.Sign(r))
	require.Equal(t, decode(f.Signature), r.Signature)
	// Repeated loss ranges retain input order; no sorting is implicit in signing.
	r.Losses[0], r.Losses[1] = r.Losses[1], r.Losses[0]
	require.Error(t, verifier.Verify(r, r.Identity, nil))
	r.Losses[0], r.Losses[1] = r.Losses[1], r.Losses[0]
	r.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
	require.Error(t, verifier.Verify(r, r.Identity, nil))
	r.ProtoReflect().SetUnknown(nil)
	r.Identity.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
	require.Error(t, verifier.Verify(r, r.Identity, nil))
	r.Identity.ProtoReflect().SetUnknown(nil)
	// Current receipt v1 authenticates retained unknown bytes in nested losses;
	// it does not silently discard them or reject all future nested fields.
	r.Losses[0].ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
	require.Error(t, verifier.Verify(r, r.Identity, nil))
	require.NoError(t, signer.Sign(r))
	require.NoError(t, verifier.Verify(r, r.Identity, nil))
	r.Losses[0].ProtoReflect().SetUnknown(nil)
	require.Error(t, verifier.Verify(r, r.Identity, nil))
}
