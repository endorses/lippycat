//go:build hunter || all

package hunt

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func newHunterRADIUSPreflightFixture(t *testing.T) *hunterPreflightFixture {
	t.Helper()
	f := newHunterPreflightFixture(t, "radius")
	previous := radiusHuntCmd
	radiusHuntCmd = f.command
	t.Cleanup(func() { radiusHuntCmd = previous })
	radiusconfig.RegisterFlags(f.command)
	return f
}

func TestHunterRADIUSLimitsRejectBeforeDebug(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"max_candidates", 0}, {"max_per_key", "SECRET-invalid"},
		{"max_suppression_keys", 1.5}, {"candidate_bytes", nil}, {"total_bytes", false},
	} {
		t.Run(tc.key, func(t *testing.T) {
			f := newHunterRADIUSPreflightFixture(t)
			setHunterPreflightLeaf(f.settings, "radius."+tc.key, tc.value)
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "SECRET-invalid-debug-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.Error(t, err)
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "pprof")
			require.NotContains(t, err.Error(), "debug")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterRADIUSProtocolSettingsRejectBeforeDebug(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"ports", []any{1812.5}},
		{"operator_scope", nil},
		{"transaction_timeout", "PRIVATE-invalid"},
		{"attribute", []any{10361}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			f := newHunterRADIUSPreflightFixture(t)
			setHunterPreflightLeaf(f.settings, "radius."+tc.key, tc.value)
			setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "PRIVATE-invalid-debug-address")
			f.load(t)
			f.command.SetArgs(nil)
			err := f.command.Execute()
			require.ErrorContains(t, err, "radius."+tc.key)
			require.NotContains(t, err.Error(), "PRIVATE")
			require.NotContains(t, err.Error(), "debug")
			require.Zero(t, f.runtimeEntered)
			f.assertNoStores(t)
		})
	}
}

func TestHunterRADIUSPreflightOwnsRuntimeCandidate(t *testing.T) {
	f := newHunterRADIUSPreflightFixture(t)
	setHunterPreflightLeaf(f.settings, "radius.max_per_key", "010")
	setHunterPreflightLeaf(f.settings, "radius.candidate_bytes", "010000000")
	setHunterPreflightLeaf(f.settings, "radius.ports", []any{1912, "1913"})
	setHunterPreflightLeaf(f.settings, "radius.transaction_timeout", "15s")
	t.Setenv("LIPPYCAT_RADIUS_OPERATOR_SCOPE", "synthetic-scope")
	f.load(t)
	f.command.RunE = func(cmd *cobra.Command, _ []string) error {
		f.runtimeEntered++
		// Mutation after preflight cannot change the candidate this execution
		// already accepted or force a second decoder sample.
		viper.Set("radius.max_per_key", "SECRET-invalid")
		viper.Set("radius.ports", false)
		viper.Set("radius.transaction_timeout", 1)
		t.Setenv("LIPPYCAT_RADIUS_OPERATOR_SCOPE", "")
		c, err := resolvedHunterRADIUSConfig(cmd)
		require.NoError(t, err)
		require.Equal(t, 10, c.Correlation.MaxPerKey)
		require.EqualValues(t, 10_000_000, c.Correlation.CandidateBytes)
		require.Equal(t, []uint16{1912, 1913}, c.Ports)
		require.Equal(t, 15*time.Second, c.Correlation.Lifetime)
		require.Equal(t, "synthetic-scope", c.Scope.OperatorScope)
		return nil
	}
	f.command.SetArgs(nil)
	require.NoError(t, f.command.Execute())
	require.Equal(t, 1, f.runtimeEntered)
	f.assertNoStores(t)
}

func TestHunterRADIUSDirectEntryResolvesLimits(t *testing.T) {
	f := newHunterRADIUSPreflightFixture(t)
	setHunterPreflightLeaf(f.settings, "radius.max_per_key", false)
	f.load(t)
	_, err := resolvedHunterRADIUSConfig(f.command)
	require.ErrorContains(t, err, "radius.max_per_key")
	f.assertNoStores(t)
}

func TestHunterRADIUSCandidateIsSingleUseAcrossExecutions(t *testing.T) {
	f := newHunterRADIUSPreflightFixture(t)
	setHunterPreflightLeaf(f.settings, "radius.max_per_key", 10)
	f.load(t)
	f.command.RunE = func(cmd *cobra.Command, _ []string) error {
		c, err := resolvedHunterRADIUSConfig(cmd)
		require.NoError(t, err)
		require.Equal(t, 10+f.runtimeEntered, c.Correlation.MaxPerKey)
		f.runtimeEntered++
		return nil
	}
	f.command.SetArgs(nil)
	require.NoError(t, f.command.Execute())
	viper.Set("radius.max_per_key", 11)
	require.NoError(t, f.command.Execute(), "each execution prepares a fresh candidate")
	viper.Set("radius.max_per_key", false)
	_, err := resolvedHunterRADIUSConfig(f.command)
	require.ErrorContains(t, err, "radius.max_per_key", "a subsequent direct entry cannot reuse a consumed candidate")
	f.assertNoStores(t)
}

func TestHunterRADIUSFailedPreparationClearsPriorCandidate(t *testing.T) {
	f := newHunterRADIUSPreflightFixture(t)
	f.load(t)
	require.NoError(t, prepareHunterRADIUSConfig(f.command))
	viper.Set("radius.max_per_key", false)
	require.ErrorContains(t, prepareHunterRADIUSConfig(f.command), "radius.max_per_key")
	_, err := resolvedHunterRADIUSConfig(f.command)
	require.ErrorContains(t, err, "radius.max_per_key", "failed preparation cannot leave an earlier candidate usable")
	f.assertNoStores(t)
}

func TestHunterRADIUSDebugFailureClearsPreparedCandidate(t *testing.T) {
	f := newHunterRADIUSPreflightFixture(t)
	setHunterPreflightLeaf(f.settings, "hunter.debug_listen", "invalid-debug-address")
	f.load(t)
	f.command.SetArgs(nil)
	require.ErrorContains(t, f.command.Execute(), "debug listener")
	viper.Set("radius.max_per_key", false)
	_, err := resolvedHunterRADIUSConfig(f.command)
	require.ErrorContains(t, err, "radius.max_per_key", "failed startup cannot leave a candidate usable by direct entry")
	f.assertNoStores(t)
}
