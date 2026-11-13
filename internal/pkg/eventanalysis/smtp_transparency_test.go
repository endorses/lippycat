package eventanalysis

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestSMTPSessionDotTransparencyPreservesLiteralDotUntilActualTerminator(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	send(false, Source{}, "MAIL FROM:<sender@example.test>\r\nRCPT TO:<recipient@example.test>\r\nDATA\r\n")
	send(true, Source{}, "250 sender\r\n250 recipient\r\n354 continue\r\n")
	send(false, Source{}, "Subject: selected\r\n\r\n..\r\n")
	for _, event := range snapshot() {
		require.Empty(t, event.Subject, "escaped single dot must not complete DATA")
	}
	for _, stream := range r.activeTCPFlows {
		if stream.smtpInData {
			require.Equal(t, ".", smtpPreviewForTest(stream))
			require.Equal(t, 2, stream.smtpBodySize)
		}
	}
	send(false, Source{}, ".receiver-strips-this-dot\r\n...\r\n")
	expected := ".\nreceiver-strips-this-dot\n.."
	found := false
	for _, stream := range r.activeTCPFlows {
		if stream.smtpInData {
			found = true
			require.Equal(t, expected, smtpPreviewForTest(stream))
			require.Equal(t, len(expected)+1, stream.smtpBodySize)
		}
	}
	require.True(t, found, "DATA remains active until its original wire terminator")
	send(false, Source{}, ".\r\n")
	var complete []events.SMTPEvent
	for _, event := range snapshot() {
		if event.Subject != "" {
			complete = append(complete, event)
		}
	}
	require.Len(t, complete, 1)
	require.Equal(t, "selected", complete[0].Subject)
	require.Zero(t, r.Stats().ReassemblyAborts)
}

func TestSMTPSessionDotTransparencyAppliesBeforeHeaderParsing(t *testing.T) {
	_, send, snapshot := smtpSessionRuntime(t)
	send(false, Source{}, "DATA\r\n")
	send(true, Source{}, "354 continue\r\n")
	send(false, Source{}, ".Subject: receiver-visible\r\n\tfolded\r\n\r\nbody\r\n.\r\n")
	var completed []events.SMTPEvent
	for _, event := range snapshot() {
		if event.Subject != "" {
			completed = append(completed, event)
		}
	}
	require.Len(t, completed, 1)
	require.Equal(t, "receiver-visible folded", completed[0].Subject)
}
