package eventanalysis

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSMTPControlRetentionRefusesConstructionBeforeOwnership(t *testing.T) {
	r := genericRetentionRuntime(t, 1<<20)
	stream := &applicationStream{runtime: r}
	held := r.ReassemblyRetentionStats().Limit
	require.True(t, r.framingRetention().reserve(held, "workspace"))
	require.False(t, stream.newSMTPControl(false))
	require.Nil(t, stream.smtpControl)
	require.Equal(t, held, r.ReassemblyRetentionStats().Used)
	require.Positive(t, r.ReassemblyRetentionStats().MetadataRejected)
	r.framingRetention().release(held)
	require.True(t, stream.newSMTPControl(false))
	require.Positive(t, r.ReassemblyRetentionStats().Used)
	stream.releaseSMTPControl()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	stream.releaseSMTPControl()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestSMTPControlRetentionStabilizesAcrossCompletedTransactions(t *testing.T) {
	r, s, send := smtpOwnershipRuntime(t)
	sequence := uint32(1001)
	var steady uint64
	for i := 0; i < 12; i++ {
		message := "MAIL FROM:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\nDATA\r\nSubject: bounded\r\n\r\nbody\r\n.\r\n"
		send(sequence, message)
		sequence += uint32(len(message))
		require.False(t, s.integrityFailed)
		require.NotNil(t, s.smtpControl)
		require.Zero(t, s.smtpControl.ControlBytes(), "retired logical commands do not survive a completed transaction")
		require.Equal(t, smtpRetentionState{}, s.smtpRetentionState)
		if i == 2 {
			steady = r.ReassemblyRetentionStats().Used
		}
		if i > 2 {
			require.Equal(t, steady, r.ReassemblyRetentionStats().Used, "control high-water backing is reused, not multiplied per transaction")
		}
	}
	require.Positive(t, steady)
	r.EOF()
	require.Nil(t, s.smtpControl)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestSMTPControlRetentionKeepsSTARTTLSOpaqueUntilRetirement(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	send(false, Source{}, "MAIL FROM:<alice@example.test>\r\nSTARTTLS\r\n")
	send(true, Source{}, "250 sender\r\n220 switch\r\n")
	s := onlyApplicationStream(t, r)
	require.NotNil(t, s.smtpControl)
	require.True(t, s.smtpControl.Opaque())
	require.Equal(t, smtpRetentionState{}, s.smtpRetentionState)
	require.Positive(t, r.ReassemblyRetentionStats().Used, "the opaque generation keeps its control tombstone")
	before := len(snapshot())
	send(false, Source{}, "DATA\r\nSubject: forbidden\r\n\r\nbody\r\n.\r\n")
	require.Len(t, snapshot(), before)
	require.True(t, s.smtpControl.Opaque())
	r.EOF()
	require.Nil(t, s.smtpControl)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestSMTPControlRetentionLargeLineWorkspaceRefusalFencesGeneration(t *testing.T) {
	r := genericRetentionRuntime(t, 128<<10)
	source := Source{NodeID: "smtp-workspace"}
	at := time.Unix(40000, 0)
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, false, 1000, true, "", at)))
	// SMTP is selected by its conventional port. This long, complete command
	// requires more transient parser workspace than the configured shared limit.
	line := make([]byte, 8192)
	for i := range line {
		line[i] = 'x'
	}
	payload := "MAIL FROM:<" + string(line) + "@example.test>\r\n"
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, false, 1001, false, payload, at)))
	s := onlyApplicationStream(t, r)
	require.True(t, s.integrityFailed)
	require.Nil(t, s.smtpControl)
	require.Empty(t, s.smtpEvidence)
	require.Positive(t, r.ReassemblyRetentionStats().WorkspaceRejected)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}
