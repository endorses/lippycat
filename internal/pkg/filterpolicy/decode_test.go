package filterpolicy_test

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"os"
	"testing"
)

func TestPolicyRecoveryRejectsOriginalDuplicateWrapperBeforeTypedNormalization(t *testing.T) {
	cfg, key := policyfixture.Config(t)
	state, err := filterpolicy.Open(cfg)
	require.NoError(t, err)
	signed, err := state.Verifier().Sign(key, 1, nil)
	require.NoError(t, err)
	require.NoError(t, state.Accept(signed, nil))
	require.NoError(t, state.Close())
	original, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	alias := append(append([]byte(nil), original...), 0x0a, 0)
	decoded := new(management.SignedPolicySnapshot)
	require.NoError(t, proto.Unmarshal(alias, decoded))
	verifier, err := filterpolicy.NewVerifier(cfg)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(decoded))
	_, err = filterpolicy.DecodeSignedSnapshot(alias)
	require.ErrorIs(t, err, filterpolicy.ErrInvalid)
	require.NoError(t, os.WriteFile(cfg.StateFile, alias, 0600))
	rejected, err := filterpolicy.Open(cfg)
	require.Error(t, err)
	require.Nil(t, rejected)
	retained, err := os.ReadFile(cfg.StateFile)
	require.NoError(t, err)
	require.Equal(t, alias, retained, "failed recovery must not rewrite protected evidence")
	require.NoError(t, os.WriteFile(cfg.StateFile, original, 0600))
	recovered, err := filterpolicy.Open(cfg)
	require.NoError(t, err)
	require.True(t, proto.Equal(signed, recovered.Latest()))
	require.NoError(t, recovered.Close())
}
func TestMediaDecodeRejectsScalarAliasAndPreservesLegacyCanonicalBytes(t *testing.T) {
	rule := &management.MediaRule{Id: "rule", Revision: 1, CaptureSignature: []byte("opaque")}
	raw, err := proto.Marshal(rule)
	require.NoError(t, err)
	decoded, err := filterpolicy.DecodeMediaRule(raw)
	require.NoError(t, err)
	require.True(t, proto.Equal(rule, decoded))
	alias := append(append([]byte(nil), raw...), protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), 1)...)
	_, err = filterpolicy.DecodeMediaRule(alias)
	require.ErrorIs(t, err, filterpolicy.ErrInvalid)
}
