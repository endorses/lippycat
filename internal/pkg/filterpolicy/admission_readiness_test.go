package filterpolicy_test

import (
	"errors"
	"os"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestUnpublishedStateCannotGrantLocalAdmission(t *testing.T) {
	var state filterpolicy.State
	require.False(t, state.AdmissionReady(false))
	require.False(t, state.AdmissionReady(true))
}

func TestAdmissionReadyTracksAcceptanceRecoveryAndClosure(t *testing.T) {
	for _, protected := range []bool{false, true} {
		t.Run(map[bool]string{false: "private", true: "encrypted"}[protected], func(t *testing.T) {
			cfg, signer := policyfixture.Config(t)
			if protected {
				cfg = policyfixture.Encrypted(t, cfg)
			}
			state, err := filterpolicy.Open(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, state.Close()) }()
			require.False(t, state.AdmissionReady(false))
			require.True(t, state.AdmissionReady(true), "explicit local startup may use an absent unfaulted owner")
			first, err := state.Verifier().Sign(signer, 1, nil)
			require.NoError(t, err)
			require.NoError(t, state.Accept(first, func(*management.PolicySnapshot) error {
				require.False(t, state.AdmissionReady(false))
				require.False(t, state.AdmissionReady(true), "an acceptance callback is never provisional local authority")
				return nil
			}))
			require.True(t, state.AdmissionReady(false))
			require.True(t, state.Ready())
			baseline, err := os.ReadFile(cfg.StateFile)
			require.NoError(t, err)
			tampered := proto.Clone(first).(*management.SignedPolicySnapshot)
			tampered.Signature[0] ^= 1
			require.Error(t, state.Accept(tampered, nil))
			require.True(t, state.AdmissionReady(false), "rejected precommit candidate restores previous readiness")
			after, err := os.ReadFile(cfg.StateFile)
			require.NoError(t, err)
			require.Equal(t, baseline, after)
			second, err := state.Verifier().Sign(signer, 2, nil)
			require.NoError(t, err)
			installationError := errors.New("local installation rejected")
			err = state.Accept(second, func(*management.PolicySnapshot) error { return installationError })
			require.ErrorIs(t, err, installationError)
			require.Equal(t, securestore.Committed, securestore.OutcomeOf(err))
			require.False(t, state.AdmissionReady(false))
			require.False(t, state.AdmissionReady(true), "durable unreconciled state cannot become local fallback")
			require.True(t, proto.Equal(second, state.Latest()))
			require.NoError(t, state.Accept(second, nil))
			require.True(t, state.AdmissionReady(false), "same durable revision may reconcile")
			require.NoError(t, state.Close())
			require.False(t, state.AdmissionReady(false))
			require.False(t, state.AdmissionReady(true))
			reopened, err := filterpolicy.Open(cfg)
			require.NoError(t, err)
			defer func() { require.NoError(t, reopened.Close()) }()
			require.False(t, reopened.AdmissionReady(false))
			require.False(t, reopened.AdmissionReady(true), "cached desired policy needs reconciliation")
			require.NoError(t, reopened.Accept(second, nil))
			require.True(t, reopened.AdmissionReady(false))
		})
	}
}
