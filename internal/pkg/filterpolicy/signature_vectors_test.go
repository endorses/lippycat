package filterpolicy

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Independently assembled protobuf bytes and Ed25519 signatures: see
// docs/signed-wire-vectors.md. Never regenerate expected bytes in these tests.
func TestCanonicalSignatureVectors(t *testing.T) {
	encoded, err := os.ReadFile("testdata/signature_vectors.json")
	require.NoError(t, err)
	var vectors []struct {
		Name      string
		Unsigned  string `json:"unsigned_hex"`
		Input     string `json:"input_hex"`
		Signature string `json:"signature_hex"`
	}
	require.NoError(t, json.Unmarshal(encoded, &vectors))
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	v := &Verifier{config: Config{Domain: "capture", AuthorityID: "authority", Owner: "shared"}, certificate: &x509.Certificate{PublicKey: key.Public(), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}}
	decode := func(s string) []byte { b, e := hex.DecodeString(s); require.NoError(t, e); return b }
	for _, f := range vectors {
		t.Run(f.Name, func(t *testing.T) {
			input, signature := decode(f.Input), decode(f.Signature)
			require.True(t, ed25519.Verify(key.Public().(ed25519.PublicKey), input, signature))
			require.False(t, ed25519.Verify(key.Public().(ed25519.PublicKey), append([]byte("other-domain\x00"), input...), signature))
			if f.Name == "media-v2" {
				r := &management.MediaRule{}
				require.NoError(t, proto.Unmarshal(decode(f.Unsigned), r))
				r.CaptureSignature = signature
				actual, e := mediaRuleSignatureInput(r)
				require.NoError(t, e)
				require.Equal(t, input, actual)
				require.NoError(t, v.VerifyMediaRule(r))
				signed, e := v.SignMediaRule(key, r)
				require.NoError(t, e)
				require.Equal(t, signature, signed.CaptureSignature)
				rejectUnknownAtEveryNode(t, r.ProtoReflect(), func() error { return v.VerifyMediaRule(r) })
				// Media repeated fields are signed in supplied order, not sorted.
				r.Call.FilterIds = []string{"a", "b"}
				signed, e = v.SignMediaRule(key, r)
				require.NoError(t, e)
				signed.Call.FilterIds = []string{"b", "a"}
				require.ErrorIs(t, v.VerifyMediaRule(signed), ErrInvalid)
			} else {
				s := &management.PolicySnapshot{}
				require.NoError(t, proto.Unmarshal(decode(f.Unsigned), s))
				actual, e := signatureInput(s)
				require.NoError(t, e)
				require.Equal(t, input, actual)
				require.NoError(t, v.Verify(&management.SignedPolicySnapshot{Snapshot: s, Signature: signature}))
				signed, e := v.SignSnapshot(key, s)
				require.NoError(t, e)
				require.Equal(t, signature, signed.Signature)
				signed.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
				require.ErrorIs(t, v.Verify(signed), ErrInvalid)
				signed.ProtoReflect().SetUnknown(nil)
				rejectUnknownAtEveryNode(t, s.ProtoReflect(), func() error { return v.Verify(&management.SignedPolicySnapshot{Snapshot: s, Signature: signature}) })
				if s.ProtocolVersion == SelectionProtocolVersion {
					expanded := proto.Clone(s).(*management.PolicySnapshot)
					expanded.SourceIds = append(expanded.SourceIds, "another")
					expanded.SelectionGrants[0].Scopes = append(expanded.SelectionGrants[0].Scopes, &management.CaptureSelectionScope{HunterId: "another", Domain: 4}, &management.CaptureSelectionScope{HunterId: "hunter", Domain: 1})
					g := proto.Clone(expanded.SelectionGrants[0]).(*management.CaptureSelectionGrant)
					g.Id = "another"
					expanded.SelectionGrants = append(expanded.SelectionGrants, g)
					first, e := v.SignSnapshot(key, expanded)
					require.NoError(t, e)
					for _, g := range expanded.SelectionGrants {
						g.Scopes[0], g.Scopes[2] = g.Scopes[2], g.Scopes[0]
					}
					expanded.SourceIds[0], expanded.SourceIds[1] = expanded.SourceIds[1], expanded.SourceIds[0]
					expanded.SelectionGrants[0], expanded.SelectionGrants[1] = expanded.SelectionGrants[1], expanded.SelectionGrants[0]
					second, e := v.SignSnapshot(key, expanded)
					require.NoError(t, e)
					require.Equal(t, first, second)
				}
				// Policy producers sort filters; verifiers require sorted IDs.
				b := proto.Clone(s.Filters[0]).(*management.Filter)
				b.Id = "shared/capture/b"
				s.Filters = append(s.Filters, b)
				ordered, e := v.SignSnapshot(key, s)
				require.NoError(t, e)
				s.Filters[0], s.Filters[1] = s.Filters[1], s.Filters[0]
				reordered, e := v.SignSnapshot(key, s)
				require.NoError(t, e)
				require.Equal(t, ordered, reordered)
				ordered.Snapshot.Filters[0], ordered.Snapshot.Filters[1] = ordered.Snapshot.Filters[1], ordered.Snapshot.Filters[0]
				require.ErrorIs(t, v.Verify(ordered), ErrInvalid)
			}
		})
	}
}

// Walk the real decoded fixture, including all populated nested message kinds.
func rejectUnknownAtEveryNode(t *testing.T, m protoreflect.Message, verify func() error) {
	t.Helper()
	m.SetUnknown([]byte{0xf8, 0x07, 0x01})
	require.Error(t, verify())
	m.SetUnknown(nil)
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if f.Kind() != protoreflect.MessageKind {
			return true
		}
		if f.IsList() {
			for i := 0; i < v.List().Len(); i++ {
				rejectUnknownAtEveryNode(t, v.List().Get(i).Message(), verify)
			}
		} else {
			rejectUnknownAtEveryNode(t, v.Message(), verify)
		}
		return true
	})
}
