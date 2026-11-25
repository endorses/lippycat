package filterpolicy_test

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func renewedPolicyCertificate(t *testing.T, key crypto.Signer) string {
	t.Helper()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"renewed-authority.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(2 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, key.Public(), key)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "renewed.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	return path
}

func TestRetainedPolicyVersionsRequireOriginalSigningKeyAcrossRenewal(t *testing.T) {
	for _, version := range []uint32{1, 2} {
		t.Run(map[uint32]string{1: "policy-v1", 2: "policy-v2"}[version], func(t *testing.T) {
			cfg, key := policyfixture.Config(t)
			state, err := filterpolicy.Open(cfg)
			require.NoError(t, err)
			t.Cleanup(func() {
				if state != nil {
					require.NoError(t, state.Close())
				}
			})
			input := &management.PolicySnapshot{ProtocolVersion: version, Domain: cfg.Domain, AuthorityId: cfg.AuthorityID, OwnerKind: "shared", Revision: 7, Filters: []*management.Filter{{Id: cfg.Namespace() + "target", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}}}
			if version == 2 {
				input = grantSnapshot()
				input.Revision = 7
			}
			signed, err := state.Verifier().SignSnapshot(key, input)
			require.NoError(t, err)
			require.NoError(t, state.Accept(signed, nil))
			require.NoError(t, state.Close())
			original, err := os.ReadFile(cfg.StateFile)
			require.NoError(t, err)

			// Certificate renewal is not signing-key rotation. The exact old
			// signature and rollback watermark remain valid under the same key.
			renewed := cfg
			renewed.TrustedCertFile = renewedPolicyCertificate(t, key)
			state, err = filterpolicy.Open(renewed)
			require.NoError(t, err)
			require.False(t, state.Ready(), "recovery must still reconcile installation")
			require.True(t, proto.Equal(signed, state.Latest()))
			reconciled := false
			require.NoError(t, state.Accept(state.Latest(), func(snapshot *management.PolicySnapshot) error {
				require.True(t, proto.Equal(input, snapshot))
				reconciled = true
				return nil
			}))
			require.True(t, reconciled)
			require.True(t, state.Ready())
			require.NoError(t, state.Close())
			after, err := os.ReadFile(cfg.StateFile)
			require.NoError(t, err)
			require.Equal(t, original, after, "renewal cannot rewrite or re-sign retained policy")

			other, otherKey := policyfixture.Config(t)
			replaced := cfg
			replaced.TrustedCertFile = other.TrustedCertFile
			rejected, err := filterpolicy.Open(replaced)
			require.ErrorIs(t, err, filterpolicy.ErrInvalid)
			require.Nil(t, rejected)
			after, err = os.ReadFile(cfg.StateFile)
			require.NoError(t, err)
			require.Equal(t, original, after, "a changed pin cannot migrate the old watermark")
			otherVerifier, err := filterpolicy.NewVerifier(replaced)
			require.NoError(t, err)
			newSignature, err := otherVerifier.SignSnapshot(otherKey, input)
			require.NoError(t, err)
			originalVerifier, err := filterpolicy.NewVerifier(renewed)
			require.NoError(t, err)
			require.ErrorIs(t, originalVerifier.Verify(newSignature), filterpolicy.ErrInvalid)
			state, err = filterpolicy.Open(renewed)
			require.NoError(t, err, "refused replacement must leave the original state recoverable")
			require.True(t, proto.Equal(signed, state.Latest()))
		})
	}
}

func TestRetainedMediaProofRenewalPreservesOriginalArtifactWithoutLiveRules(t *testing.T) {
	cfg, key := policyfixture.Config(t)
	verifier, err := filterpolicy.NewVerifier(cfg)
	require.NoError(t, err)
	policy, err := verifier.SignSnapshot(key, grantSnapshot())
	require.NoError(t, err)
	proof, err := verifier.SignMediaRule(key, selectionRule())
	require.NoError(t, err)
	policyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(policy)
	require.NoError(t, err)
	proofBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(proof)
	require.NoError(t, err)
	spoolConfig := packetspool.Config{Directory: filepath.Join(t.TempDir(), "packets"), SourceID: "hunter", DestinationID: "receiver", AckScope: packetspool.Receiver, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(spoolConfig))
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() {
		if spool != nil {
			require.NoError(t, spool.Close())
		}
	})
	stored, err := spool.Enqueue(&data.PacketBatch{SignedCapturePolicy: policyBytes, Packets: []*data.CapturedPacket{{Data: []byte("original captured media"), TimestampNs: 50, CaptureSelectionProof: proofBytes}}})
	require.NoError(t, err)
	before, err := proto.MarshalOptions{Deterministic: true}.Marshal(stored.Batch)
	require.NoError(t, err)
	identity := spool.Identity()
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.Equal(t, identity, spool.Identity())
	recovered, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	require.Len(t, recovered, 1)
	batch := recovered[0]
	after, err := proto.MarshalOptions{Deterministic: true}.Marshal(batch)
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, policyBytes, batch.SignedCapturePolicy)
	require.Equal(t, proofBytes, batch.Packets[0].CaptureSelectionProof)
	decodedPolicy, err := filterpolicy.DecodeSignedSnapshot(batch.SignedCapturePolicy)
	require.NoError(t, err)
	decodedProof, err := filterpolicy.DecodeMediaRule(batch.Packets[0].CaptureSelectionProof)
	require.NoError(t, err)
	renewed := cfg
	renewed.TrustedCertFile = renewedPolicyCertificate(t, key)
	renewedVerifier, err := filterpolicy.NewVerifier(renewed)
	require.NoError(t, err)
	// No live rule store is reconstructed. Historical authenticity remains
	// distinct from current capture authorization and does not refresh expiry.
	require.NoError(t, renewedVerifier.Verify(decodedPolicy))
	require.NoError(t, renewedVerifier.VerifyMediaRule(decodedProof))
	require.EqualValues(t, 99, decodedProof.ExpiresAtNs)
	other, _ := policyfixture.Config(t)
	otherVerifier, err := filterpolicy.NewVerifier(other)
	require.NoError(t, err)
	status := spool.Status()
	require.ErrorIs(t, otherVerifier.Verify(decodedPolicy), filterpolicy.ErrInvalid)
	require.ErrorIs(t, otherVerifier.VerifyMediaRule(decodedProof), filterpolicy.ErrInvalid)
	require.Equal(t, status, spool.Status(), "failed authentication cannot retire retained payload")
	require.True(t, spool.Contains(stored.Sequence))
	stillRetained, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	after, err = proto.MarshalOptions{Deterministic: true}.Marshal(stillRetained[0])
	require.NoError(t, err)
	require.Equal(t, before, after)
}
