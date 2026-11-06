package admissionintegration

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/stretchr/testify/require"
)

func TestDisabledPreparedSelectorsStillHaveSingleUseOwnership(t *testing.T) {
	session := &Session{}
	policy, err := session.PrepareSelectors(t.Context(), nil, true)
	require.NoError(t, err)
	require.NoError(t, policy.Commit())
	require.Error(t, policy.Commit())
	require.NoError(t, policy.Close())
	require.NoError(t, policy.Close())
	policy, err = session.PrepareSelectors(t.Context(), nil, true)
	require.NoError(t, err)
	require.NoError(t, policy.Close())
	require.Error(t, policy.Commit())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = session.PrepareSelectors(ctx, nil, true)
	require.ErrorIs(t, err, context.Canceled)
	session.Config = mediaadmission.DefaultConfig()
	session.Config.Enabled = true
	_, err = session.PrepareSelectors(t.Context(), nil, false)
	require.ErrorContains(t, err, "no controller")
}
