package destinationaccess

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDefaultAndBlockEnableLifetime(t *testing.T) {
	initial := Default()
	require.Equal(t, State{Version: 1, Mode: Enabled}, initial)
	require.NoError(t, initial.Validate())
	for _, reason := range []Reason{ReasonOperatorBlock, ReasonAuthenticationRejected, ReasonPermissionDenied} {
		blocked, err := initial.Block(reason)
		require.NoError(t, err)
		require.NoError(t, blocked.Validate())
		require.Equal(t, Blocked, blocked.Mode)
		require.Equal(t, reason, blocked.Reason)
		require.Len(t, blocked.Generation, 32)
		require.Equal(t, State{Version: 1, Mode: Enabled}, initial, "block must not mutate its input")
		enabled, err := blocked.EnableAfterAuthentication(blocked)
		require.NoError(t, err)
		require.NoError(t, enabled.Validate())
		require.Equal(t, Enabled, enabled.Mode)
		require.Empty(t, enabled.Reason)
		require.Equal(t, blocked.Generation, enabled.Generation)
		require.Equal(t, Blocked, blocked.Mode, "enable must not mutate the blocked input")
		next, err := enabled.Block(reason)
		require.NoError(t, err)
		require.NotEqual(t, blocked.Generation, next.Generation)
	}
}

func TestEveryBlockFencesEarlierAuthenticatedEnable(t *testing.T) {
	first, err := Default().Block(ReasonPermissionDenied)
	require.NoError(t, err)
	for _, reason := range []Reason{ReasonPermissionDenied, ReasonOperatorBlock, ReasonAuthenticationRejected} {
		current, err := first.Block(reason)
		require.NoError(t, err)
		require.NotEqual(t, first.Generation, current.Generation)
		refused, err := current.EnableAfterAuthentication(first)
		require.ErrorIs(t, err, ErrStateChanged)
		require.Zero(t, refused)
		enabled, err := current.EnableAfterAuthentication(current)
		require.NoError(t, err)
		_, err = enabled.EnableAfterAuthentication(current)
		require.ErrorIs(t, err, ErrStateChanged)
	}
	changed := first
	changed.Reason = ReasonOperatorBlock
	_, err = first.EnableAfterAuthentication(changed)
	require.ErrorIs(t, err, ErrStateChanged, "CAS must compare reason as well as generation")
	_, err = Default().EnableAfterAuthentication(Default())
	require.ErrorIs(t, err, ErrStateChanged)
}

func TestStateValidationRejectsMalformedAndCrossFieldValues(t *testing.T) {
	generation := strings.Repeat("a0", 16)
	valid := []State{
		Default(), {Version: 1, Mode: Enabled, Generation: generation},
		{Version: 1, Mode: Blocked, Reason: ReasonOperatorBlock, Generation: generation},
		{Version: 1, Mode: Blocked, Reason: ReasonAuthenticationRejected, Generation: strings.Repeat("0", 32)},
		{Version: 1, Mode: Blocked, Reason: ReasonPermissionDenied, Generation: strings.Repeat("f", 32)},
	}
	for _, state := range valid {
		require.NoError(t, state.Validate())
	}
	invalid := []State{
		{}, {Version: 2, Mode: Enabled}, {Version: 1}, {Version: 1, Mode: "ENABLED"},
		{Version: 1, Mode: Enabled, Reason: ReasonOperatorBlock},
		{Version: 1, Mode: Enabled, Reason: "server secret"},
		{Version: 1, Mode: Enabled, Generation: strings.Repeat("A", 32)},
		{Version: 1, Mode: Enabled, Generation: strings.Repeat("a", 31)},
		{Version: 1, Mode: Enabled, Generation: strings.Repeat("a", 33)},
		{Version: 1, Mode: Enabled, Generation: strings.Repeat("g", 32)},
		{Version: 1, Mode: Enabled, Generation: " " + strings.Repeat("a", 31)},
		{Version: 1, Mode: Blocked, Generation: generation},
		{Version: 1, Mode: Blocked, Reason: ReasonOperatorBlock},
		{Version: 1, Mode: Blocked, Reason: "permission_denied: server secret", Generation: generation},
	}
	for _, state := range invalid {
		err := state.Validate()
		require.Error(t, err)
		require.NotContains(t, err.Error(), "server secret")
		next, err := state.Block(ReasonOperatorBlock)
		require.Error(t, err)
		require.Zero(t, next)
		next, err = state.EnableAfterAuthentication(state)
		require.Error(t, err)
		require.Zero(t, next)
	}
	for _, reason := range []Reason{"", "operator", "Permission_Denied", "permission_denied: server secret"} {
		state, err := Default().Block(reason)
		require.Error(t, err)
		require.Zero(t, state)
		require.NotContains(t, err.Error(), "server secret")
	}
	blocked, err := Default().Block(ReasonOperatorBlock)
	require.NoError(t, err)
	_, err = blocked.EnableAfterAuthentication(State{})
	require.Error(t, err)
}

func TestStateJSONRoundTripPreservesExactCASValue(t *testing.T) {
	blocked, err := Default().Block(ReasonAuthenticationRejected)
	require.NoError(t, err)
	encoded, err := json.Marshal(blocked)
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(encoded, &fields))
	require.Len(t, fields, 4)
	require.EqualValues(t, 1, fields["version"])
	require.Equal(t, "blocked", fields["mode"])
	require.Equal(t, "authentication_rejected", fields["reason"])
	require.Equal(t, blocked.Generation, fields["generation"])
	var restored State
	require.NoError(t, json.Unmarshal(encoded, &restored))
	require.NoError(t, restored.Validate())
	require.Equal(t, blocked, restored)
	_, err = restored.EnableAfterAuthentication(blocked)
	require.NoError(t, err)
}

func TestConcurrentIndependentTransitionsPreserveInput(t *testing.T) {
	original, err := Default().Block(ReasonPermissionDenied)
	require.NoError(t, err)
	const count = 32
	results := make(chan State, count)
	failures := make(chan error, count)
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			next, err := original.Block(ReasonPermissionDenied)
			if err != nil {
				failures <- err
				return
			}
			enabled, err := next.EnableAfterAuthentication(next)
			if err != nil {
				failures <- err
				return
			}
			results <- enabled
		})
	}
	wg.Wait()
	close(results)
	close(failures)
	for err := range failures {
		require.NoError(t, err)
	}
	seen := map[string]bool{original.Generation: true}
	for state := range results {
		require.NoError(t, state.Validate())
		require.Equal(t, Enabled, state.Mode)
		require.False(t, seen[state.Generation])
		seen[state.Generation] = true
	}
	require.Len(t, seen, count+1)
	require.Equal(t, Blocked, original.Mode)
	require.Equal(t, ReasonPermissionDenied, original.Reason)
}
