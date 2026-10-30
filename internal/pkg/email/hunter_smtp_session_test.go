//go:build hunter || all

package email

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHunterSMTPApprovalCannotCrossObservationScope(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, true, f)
	a, b := mailScope(t, "a"), mailScope(t, "b")
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	p.ProcessPacket(processorMailPacket(t, a, 100, true, commands, clock.Now()))
	p.ProcessPacket(processorMailDirectionalPacket(t, b, 900, false, true, "250 sender\r\n354 continue\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, a, uint32(101+len(commands)), false, "Subject: unavailable\r\n\r\nbody\r\n.\r\n", clock.Now()))
	p.Close()
	require.Empty(t, f.results, "a captured approval from another observation cannot authorize this DATA")
}

func TestHunterSMTPStartTLSStopsRetentionAndPlaintextSelection(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, true, f)
	scope := mailScope(t, "a")
	seq := processorMailStartData(t, p, scope, 100, "DATA\r\n", clock.Now())
	body := "Subject: clear\r\n\r\nclear\r\n.\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, seq, false, body, clock.Now()))
	for i := 0; i < 3; i++ {
		require.Equal(t, "clear", processorMailTake(t, f).metadata.Email.Subject)
	}
	seq += uint32(len(body))
	serverSeq := uint32(40100 + len("354 continue\r\n"))
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, serverSeq, false, true, "250 accepted\r\n", clock.Now()))
	serverSeq += uint32(len("250 accepted\r\n"))
	startTLS := "STARTTLS\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, seq, false, startTLS, clock.Now()))
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, serverSeq, false, true, "220 ready\r\nSubject: ciphertext\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, seq+uint32(len(startTLS)), false, "DATA\r\nSubject: hidden\r\n\r\nhidden\r\n.\r\n", clock.Now()))
	require.Eventually(t, func() bool { return atomic.LoadInt64(&p.factory.active) == 0 && p.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond)
	require.Zero(t, p.GetBufferStats().AbortedSessions, "successful STARTTLS is an opacity transition")
	require.Zero(t, p.GetBufferStats().LostPackets)
	require.Empty(t, f.results)
}
