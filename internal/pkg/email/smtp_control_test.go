package email

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSMTPControlExternalReplyOwnershipReleasesAcrossTransactions(t *testing.T) {
	c := NewSMTPControl(1024, false)
	var clientOffset, serverOffset int64
	for i := 0; i < 20; i++ {
		commands := "DATA\r\n"
		require.True(t, c.ObserveWithBudget(smtpStateSG{data: []byte(commands)}, 128))
		clientOffset += int64(len(commands))
		resolved, approved := c.DataDecision(clientOffset)
		require.False(t, resolved)
		require.False(t, approved)
		reply := "354 continue\r\n"
		require.True(t, c.ObserveWithBudget(smtpStateSG{data: []byte(reply), server: true}, 256))
		resolved, approved = c.DataDecision(clientOffset)
		require.True(t, resolved)
		require.True(t, approved)
		require.True(t, c.ServerRangeHeld(serverOffset, serverOffset+int64(len(reply))))
		c.ServerConsumed(serverOffset, serverOffset+int64(len(reply)))
		serverOffset += int64(len(reply))
		body := "\r\nbody\r\n.\r\n"
		require.True(t, c.ObserveWithBudget(smtpStateSG{data: []byte(body)}, 256))
		c.FinishData(clientOffset)
		clientOffset += int64(len(body))
		require.False(t, c.ServerRangeHeld(0, serverOffset))
		final := "250 accepted\r\n"
		require.True(t, c.ObserveWithBudget(smtpStateSG{data: []byte(final), server: true}, 256))
		c.ServerConsumed(serverOffset, serverOffset+int64(len(final)))
		serverOffset += int64(len(final))
		require.Zero(t, c.ControlBytes(), "external consumers must not retain retired control descriptors")
	}
}

func TestSMTPControlReservesWithinCallerSharedBudget(t *testing.T) {
	for _, available := range []int{-1, 0, 1, 63, 64, 127, 128} {
		c := NewSMTPControl(1024, false)
		accepted := c.ObserveWithBudget(smtpStateSG{data: []byte("DATA\r\n")}, available)
		require.Equal(t, available >= 128, accepted)
		require.LessOrEqual(t, c.ControlBytes(), max(0, available))
	}
	c := NewSMTPControl(1024, false)
	require.True(t, c.ObserveWithBudget(smtpStateSG{data: []byte("DATA\r\n")}, 128))
	require.False(t, c.ObserveWithBudget(smtpStateSG{data: []byte("354 continue\r\n"), server: true}, 127))
	c.End()
	resolved, approved := c.DataDecision(6)
	require.True(t, resolved)
	require.False(t, approved)
}
