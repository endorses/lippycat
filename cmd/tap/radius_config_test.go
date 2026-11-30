//go:build tap || all

package tap

import (
	"io"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func newTapRADIUSPreflightFixture(t *testing.T) *cobra.Command {
	t.Helper()
	previousViper, previousFlags := *viper.GetViper(), filterStoreFlags
	t.Cleanup(func() {
		*viper.GetViper(), filterStoreFlags = previousViper, previousFlags
	})
	*viper.GetViper() = *viper.New()
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	t.Setenv("LC_PPROF_ADDR", "")
	viper.Set("tap.insecure", true)
	viper.Set("tap.interfaces", []string{"lo"})
	viper.Set("tap.debug_listen", "PRIVATE-invalid-debug-address")
	command := &cobra.Command{
		Use:               "radius",
		SilenceErrors:     true,
		SilenceUsage:      true,
		PersistentPreRunE: TapCmd.PersistentPreRunE,
		RunE: func(*cobra.Command, []string) error {
			t.Fatal("RADIUS runtime started without a checked configuration")
			return nil
		},
	}
	radiusconfig.RegisterFlags(command)
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs(nil)
	return command
}

func TestTapOrdinaryRADIUSSettingsRejectBeforeDebug(t *testing.T) {
	cmd := newTapRADIUSPreflightFixture(t)
	viper.Set("radius.ports", []any{1812.0})
	err := cmd.Execute()
	require.ErrorContains(t, err, "radius.ports")
	require.NotContains(t, err.Error(), "PRIVATE")
	require.NotContains(t, err.Error(), "debug")
}

func TestTapOrdinaryRADIUSPreparedCandidateIsOwnedAndConsumedOnce(t *testing.T) {
	cmd := newTapRADIUSPreflightFixture(t)
	viper.Set("tap.debug_listen", "")
	viper.Set("radius.ports", []any{1912, "1913"})
	viper.Set("radius.transaction_timeout", "15s")
	t.Setenv("LIPPYCAT_RADIUS_OPERATOR_SCOPE", "synthetic-scope")
	runtimeEntered := false
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		runtimeEntered = true
		viper.Set("radius.ports", []any{1812.0})
		viper.Set("radius.transaction_timeout", 2)
		t.Setenv("LIPPYCAT_RADIUS_OPERATOR_SCOPE", "")
		c, err := radiusconfig.ResolvePrepared(cmd, viper.GetViper())
		require.NoError(t, err)
		require.Equal(t, []uint16{1912, 1913}, c.Ports)
		require.Equal(t, 15*time.Second, c.Correlation.Lifetime)
		require.Equal(t, "synthetic-scope", c.Scope.OperatorScope)
		_, err = radiusconfig.ResolvePrepared(cmd, viper.GetViper())
		require.ErrorContains(t, err, "radius.operator_scope")
		return nil
	}
	require.NoError(t, cmd.Execute())
	require.True(t, runtimeEntered)
}

func TestTapOrdinaryRADIUSFailedDebugDiscardsCandidate(t *testing.T) {
	cmd := newTapRADIUSPreflightFixture(t)
	viper.Set("radius.ports", []any{1912})
	require.ErrorContains(t, cmd.Execute(), "debug listener")
	viper.Set("radius.ports", false)
	_, err := radiusconfig.ResolvePrepared(cmd, viper.GetViper())
	require.ErrorContains(t, err, "radius.ports")
}
