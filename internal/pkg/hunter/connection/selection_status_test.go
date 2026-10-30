//go:build hunter || all

package connection

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCooldownRetainsFailureUntilNextAttempt(t *testing.T) {
	m := &Manager{}
	m.setSelection("retrying", "processor.example:55555", "required event kind 12 was not accepted")
	m.setCooldownSelection()
	status := m.Status()
	require.Equal(t, "waiting", status.State)
	require.Empty(t, status.ActiveEndpoint)
	require.Empty(t, status.AttemptEndpoint)
	require.Equal(t, "all processors cooling down: required event kind 12 was not accepted", status.Reason)
	m.setCooldownSelection()
	require.Equal(t, status.Reason, m.Status().Reason, "another timer wait must not duplicate the reason")
	m.setSelection("connecting", "alternative.example:55555", "attempting processor")
	require.Equal(t, "attempting processor", m.Status().Reason)
	m.setCooldownSelection()
	require.Equal(t, "all processors cooling down", m.Status().Reason, "a different attempt must not inherit an older rejection")
}
