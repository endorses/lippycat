package filterpolicy_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type profileVector struct {
	Name     string
	Unsigned string `json:"unsigned_hex"`
	Input    string `json:"input_hex"`
}

func profileVectors(t *testing.T, file string) []profileVector {
	t.Helper()
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var vectors []profileVector
	require.NoError(t, json.Unmarshal(raw, &vectors))
	return vectors
}
func profileBytes(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	require.NoError(t, err)
	return raw
}

// Every supported key family signs the independently assembled golden inputs.
// ECDSA signatures are randomized: authenticate against the fixed input instead
// of inventing a deterministic signature fixture for that algorithm.
func TestSigningProfilesAuthenticateGoldenInputsAcrossReceivers(t *testing.T) {
	policies := profileVectors(t, "testdata/signature_vectors.json")
	receipts := profileVectors(t, "../packetreceipt/testdata/signature_vectors.json")
	require.Len(t, receipts, 1)
	profiles := []struct {
		name      string
		key       func() (crypto.Signer, error)
		algorithm x509.SignatureAlgorithm
	}{
		{"ed25519", func() (crypto.Signer, error) { _, key, err := ed25519.GenerateKey(rand.Reader); return key, err }, x509.PureEd25519},
		{"ecdsa-p256", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }, x509.ECDSAWithSHA256},
		{"ecdsa-p384", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }, x509.ECDSAWithSHA256},
		{"ecdsa-p521", func() (crypto.Signer, error) { return ecdsa.GenerateKey(elliptic.P521(), rand.Reader) }, x509.ECDSAWithSHA256},
		{"rsa-2048", func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 2048) }, x509.SHA256WithRSA},
		{"rsa-3072", func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, 3072) }, x509.SHA256WithRSA},
	}
	wrongConfig, _ := policyfixture.Config(t)
	wrongConfig.AuthorityID = "authority"
	wrongPolicy, err := filterpolicy.NewVerifier(wrongConfig)
	require.NoError(t, err)
	wrongReceipt, err := packetreceipt.LoadVerifier("authority", wrongConfig.TrustedCertFile)
	require.NoError(t, err)
	for _, profile := range profiles {
		t.Run(profile.name, func(t *testing.T) {
			key, err := profile.key()
			require.NoError(t, err)
			config, _ := policyfixture.ConfigWithSigner(t, key)
			config.AuthorityID = "authority"
			producer, err := filterpolicy.NewVerifier(config)
			require.NoError(t, err)
			loadedKey, err := producer.ReadSigner(config.SigningKeyFile)
			require.NoError(t, err)
			receiver, err := filterpolicy.NewVerifier(config)
			require.NoError(t, err)
			// This x509 verifier is independent of the product's signing-input helper.
			certificate := &x509.Certificate{PublicKey: key.Public()}
			verifyInput := func(t *testing.T, input, signature []byte) {
				t.Helper()
				require.NoError(t, certificate.CheckSignature(profile.algorithm, input, signature))
				require.Error(t, certificate.CheckSignature(profile.algorithm, append([]byte("wrong-domain\x00"), input...), signature))
			}
			for _, vector := range policies {
				t.Run(vector.Name, func(t *testing.T) {
					expectedInput := profileBytes(t, vector.Input)
					if vector.Name == "media-v2" {
						rule := new(management.MediaRule)
						require.NoError(t, proto.Unmarshal(profileBytes(t, vector.Unsigned), rule))
						signed, err := producer.SignMediaRule(loadedKey, rule)
						require.NoError(t, err)
						verifyInput(t, expectedInput, signed.CaptureSignature)
						raw, err := proto.Marshal(signed)
						require.NoError(t, err)
						received, err := filterpolicy.DecodeMediaRule(raw)
						require.NoError(t, err)
						require.NoError(t, receiver.VerifyMediaRule(received))
						require.ErrorIs(t, wrongPolicy.VerifyMediaRule(received), filterpolicy.ErrInvalid)
						received.Revision++
						require.ErrorIs(t, receiver.VerifyMediaRule(received), filterpolicy.ErrInvalid)
					} else {
						snapshot := new(management.PolicySnapshot)
						require.NoError(t, proto.Unmarshal(profileBytes(t, vector.Unsigned), snapshot))
						signed, err := producer.SignSnapshot(loadedKey, snapshot)
						require.NoError(t, err)
						verifyInput(t, expectedInput, signed.Signature)
						raw, err := proto.Marshal(signed)
						require.NoError(t, err)
						received, err := filterpolicy.DecodeSignedSnapshot(raw)
						require.NoError(t, err)
						require.NoError(t, receiver.Verify(received))
						require.ErrorIs(t, wrongPolicy.Verify(received), filterpolicy.ErrInvalid)
						received.Snapshot.Revision++
						require.ErrorIs(t, receiver.Verify(received), filterpolicy.ErrInvalid)
					}
				})
			}
			t.Run("receipt-v1", func(t *testing.T) {
				signer, err := packetreceipt.LoadSigner("authority", config.TrustedCertFile, config.SigningKeyFile)
				require.NoError(t, err)
				verifier, err := packetreceipt.LoadVerifier("authority", config.TrustedCertFile)
				require.NoError(t, err)
				receipt := new(data.RawPacketReceipt)
				require.NoError(t, proto.Unmarshal(profileBytes(t, receipts[0].Unsigned), receipt))
				require.NoError(t, signer.Sign(receipt))
				verifyInput(t, profileBytes(t, receipts[0].Input), receipt.Signature)
				raw, err := proto.Marshal(receipt)
				require.NoError(t, err)
				received := new(data.RawPacketReceipt)
				require.NoError(t, signedwire.Validate(raw, received.ProtoReflect().Descriptor()))
				require.NoError(t, proto.Unmarshal(raw, received))
				require.NoError(t, verifier.Verify(received, receipt.Identity, nil))
				require.Error(t, wrongReceipt.Verify(received, receipt.Identity, nil))
				received.Sequence++
				require.Error(t, verifier.Verify(received, receipt.Identity, nil))
			})
		})
	}
}

func TestSigningTrustRejectsWeakRSAAndMismatchedPrivateKeys(t *testing.T) {
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	config, _ := policyfixture.ConfigWithSigner(t, weak)
	_, err = filterpolicy.NewVerifier(config)
	require.ErrorContains(t, err, "too small")
	_, err = packetreceipt.LoadVerifier("authority", config.TrustedCertFile)
	require.ErrorContains(t, err, "RSA >=2048")
	_, err = packetreceipt.LoadSigner("authority", config.TrustedCertFile, config.SigningKeyFile)
	require.ErrorContains(t, err, "RSA >=2048")

	trusted, _ := policyfixture.Config(t)
	other, _ := policyfixture.Config(t)
	verifier, err := filterpolicy.NewVerifier(trusted)
	require.NoError(t, err)
	_, err = verifier.ReadSigner(other.SigningKeyFile)
	require.ErrorContains(t, err, "does not match")
	_, err = packetreceipt.LoadSigner("authority", trusted.TrustedCertFile, other.SigningKeyFile)
	require.Error(t, err)
}
