//go:build hunter || all

package email

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHunterMailCompletionLeavesLaterTransactionsQueued(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 32), entered: make(chan struct{}), release: make(chan struct{})}
	p, clock := processorMail(t, MailBufferConfig{}, true, f)
	scope := mailScope(t, "transaction-frontier")
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	reply := "250 OK\r\n354 continue\r\n"
	client := processorMailStartData(t, p, scope, 100, commands, clock.Now())
	body := func(subject string) string { return "Subject: " + subject + "\r\n\r\nbody\r\n.\r\n" }
	firstBody := body("first")
	p.ProcessPacket(processorMailPacket(t, scope, client, false, firstBody, clock.Now()))
	client += uint32(len(firstBody))
	select {
	case <-f.entered:
	case <-time.After(time.Second):
		t.Fatal("first callback did not block")
	}
	released := false
	defer func() {
		if !released {
			close(f.release)
		}
	}()
	server := uint32(40100 + len(reply))
	for _, subject := range []string{"second", "third"} {
		p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, "250 accepted\r\n", clock.Now()))
		server += uint32(len("250 accepted\r\n"))
		p.ProcessPacket(processorMailPacket(t, scope, client, false, commands, clock.Now()))
		client += uint32(len(commands))
		p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, reply, clock.Now()))
		server += uint32(len(reply))
		text := body(subject)
		p.ProcessPacket(processorMailPacket(t, scope, client, false, text, clock.Now()))
		client += uint32(len(text))
	}
	close(f.release)
	released = true
	got := map[string]int{}
	for range 9 {
		result := processorMailTake(t, f)
		subject := result.metadata.Email.Subject
		got[subject]++
		text := string(result.info.Packet.ApplicationLayer().Payload())
		if strings.Contains(text, "Subject:") {
			require.Contains(t, text, "Subject: "+subject+"\r\n")
		}
	}
	require.Equal(t, map[string]int{"first": 3, "second": 3, "third": 3}, got)
	require.Empty(t, f.results)
}

func TestHunterMailCompletionRefusesPacketCrossingMessageBoundary(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
	p, clock := processorMail(t, MailBufferConfig{}, true, f)
	scope := mailScope(t, "crossed-frontier")
	client := processorMailStartData(t, p, scope, 100, "DATA\r\n", clock.Now())
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: first\r\n\r\nbody\r\n.\r\nMAIL FROM:<later@example.test>\r\n", clock.Now()))
	require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
	require.Empty(t, f.results)
	require.EqualValues(t, 3, p.GetBufferStats().LostPackets)
}

func TestHunterMailDelayedResetPreservesLaterTransaction(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16), entered: make(chan struct{}), release: make(chan struct{})}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	scope := mailScope(t, "reset-frontier")
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	client := processorMailStartData(t, p, scope, 100, commands, clock.Now())
	first := "Subject: first\r\n\r\nbody\r\n.\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, client, false, first, clock.Now()))
	client += uint32(len(first))
	select {
	case <-f.entered:
	case <-time.After(time.Second):
		t.Fatal("callback did not block")
	}
	released := false
	defer func() {
		if !released {
			close(f.release)
		}
	}()
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "RSET\r\n", clock.Now()))
	client += uint32(len("RSET\r\n"))
	p.ProcessPacket(processorMailPacket(t, scope, client, false, commands, clock.Now()))
	client += uint32(len(commands))
	server := uint32(40100 + len("250 OK\r\n354 continue\r\n"))
	for _, text := range []string{"250 accepted\r\n", "250 reset\r\n", "250 OK\r\n354 continue\r\n"} {
		p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, text, clock.Now()))
		server += uint32(len(text))
	}
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: later\r\n\r\nbody\r\n.\r\n", clock.Now()))
	close(f.release)
	released = true
	subjects := map[string]int{}
	for range 6 {
		r := processorMailTake(t, f)
		subjects[r.metadata.Email.Subject]++
	}
	require.Equal(t, map[string]int{"first": 3, "later": 3}, subjects)
	require.Eventually(t, func() bool { return p.GetBufferStats().DiscardedPackets == 3 }, time.Second, time.Millisecond)
	require.Zero(t, p.GetBufferStats().AbortedSessions)
	require.Empty(t, f.results)
}

func TestHunterMailReplacementEnvelopeDoesNotSelectAbandonedOriginals(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{SenderPatterns: []string{"selected@example.test"}}))
	scope := mailScope(t, "replacement-envelope")
	old := "MAIL FROM:<abandoned@example.test>\r\nRCPT TO:<old@example.test>\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, 100, true, old, clock.Now()))
	oldReply := "250 abandoned sender\r\n250 old recipient\r\n"
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, 40100, false, true, oldReply, clock.Now()))
	client := uint32(101 + len(old))
	commands := "MAIL FROM:<selected@example.test>\r\nDATA\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, client, false, commands, clock.Now()))
	client += uint32(len(commands))
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, uint32(40100+len(oldReply)), false, true, "250 OK\r\n354 continue\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
	for range 3 {
		result := processorMailTake(t, f)
		require.Equal(t, "selected@example.test", result.metadata.Email.MailFrom)
		require.Empty(t, result.metadata.Email.RcptTo)
		require.NotContains(t, string(result.info.Packet.Data()), "abandoned")
		require.NotContains(t, string(result.info.Packet.Data()), "old@example.test")
	}
	require.Empty(t, f.results)
	require.EqualValues(t, 2, p.GetBufferStats().DiscardedPackets)
}

func TestHunterMailSelectedTransactionExcludesPreviousAcceptance(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected"}}))
	scope := mailScope(t, "acceptance-ownership")
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	client := processorMailStartData(t, p, scope, 100, commands, clock.Now())
	old := "Subject: unselected\r\n\r\nbody\r\n.\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, client, false, old, clock.Now()))
	client += uint32(len(old))
	server := uint32(40100 + len("250 OK\r\n354 continue\r\n"))
	acceptance := "250 previous-unselected-transaction\r\n"
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, acceptance, clock.Now()))
	server += uint32(len(acceptance))
	p.ProcessPacket(processorMailPacket(t, scope, client, false, commands, clock.Now()))
	client += uint32(len(commands))
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, "250 OK\r\n354 continue\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
	for range 3 {
		result := processorMailTake(t, f)
		require.Equal(t, "selected", result.metadata.Email.Subject)
		require.NotContains(t, string(result.info.Packet.Data()), "unselected")
	}
	require.Empty(t, f.results)
	require.Eventually(t, func() bool { return p.GetBufferStats().DiscardedPackets == 4 }, time.Second, time.Millisecond)
}

func TestHunterMailRefusesCoalescedAbandonedAndReplacementEnvelope(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	scope := mailScope(t, "coalesced-envelope")
	commands := "MAIL FROM:<abandoned@example.test>\r\nMAIL FROM:<selected@example.test>\r\nDATA\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, 100, true, commands, clock.Now()))
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, 40100, false, true, "250 abandoned\r\n250 selected\r\n354 continue\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, uint32(101+len(commands)), false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
	require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
	require.Empty(t, f.results)
}

func TestHunterMailRefusesCoalescedPreviousAcceptanceAndCurrentReplies(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected"}}))
	scope := mailScope(t, "coalesced-reply")
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	client := processorMailStartData(t, p, scope, 100, commands, clock.Now())
	old := "Subject: unselected\r\n\r\nbody\r\n.\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, client, false, old, clock.Now()))
	client += uint32(len(old))
	p.ProcessPacket(processorMailPacket(t, scope, client, false, commands, clock.Now()))
	client += uint32(len(commands))
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, uint32(40100+len("250 OK\r\n354 continue\r\n")), false, true, "250 previous-secret\r\n250 OK\r\n354 continue\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
	require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
	require.Empty(t, f.results)
}

func TestHunterMailControlOriginalsDoNotInheritMessageSelection(t *testing.T) {
	for _, mode := range []string{"client-first", "server-first", "sequence-wrap"} {
		t.Run(mode, func(t *testing.T) {
			f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
			p, clock := processorMail(t, MailBufferConfig{}, false, f)
			p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected"}}))
			scope := mailScope(t, "explicit-ownership-"+mode)
			client, server := uint32(100), uint32(40100)
			discarded := uint64(2)
			if mode == "sequence-wrap" {
				client = ^uint32(0) - 20
			}
			if mode == "server-first" {
				greeting := "220 unrelated greeting\r\n"
				p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, true, true, greeting, clock.Now()))
				server += 1 + uint32(len(greeting))
				discarded++
			}
			clientParts := []string{"MAIL FROM:<selected@example.test>\r\n", "NOOP private-control\r\n", "RCPT TO:<second@example.test>\r\nDATA\r\n"}
			for i, text := range clientParts {
				p.ProcessPacket(processorMailPacket(t, scope, client, i == 0, text, clock.Now()))
				client += uint32(len(text))
				if i == 0 {
					client++
				}
			}
			for _, text := range []string{"250 sender\r\n", "250 private-control\r\n", "250 recipient\r\n354 continue\r\n"} {
				p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, text, clock.Now()))
				server += uint32(len(text))
			}
			p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
			for range 5 {
				result := processorMailTake(t, f)
				require.Equal(t, "selected", result.metadata.Email.Subject)
				require.NotContains(t, string(result.info.Packet.Data()), "private-control")
				require.NotContains(t, string(result.info.Packet.Data()), "unrelated greeting")
				require.Equal(t, scope, result.info.ObservationScope)
			}
			require.Eventually(t, func() bool { return p.GetBufferStats().TotalPackets == 0 }, time.Second, time.Millisecond)
			require.Empty(t, f.results)
			require.Equal(t, discarded, p.GetBufferStats().DiscardedPackets)
			require.Zero(t, p.GetBufferStats().AbortedSessions)
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
			require.Zero(t, p.GetBufferStats().RetainedBytes)
			require.Zero(t, p.GetBufferStats().ActiveBuffers)
		})
	}
}

func TestHunterMailRefusesIndivisibleTransactionAndControlOriginals(t *testing.T) {
	for _, side := range []string{"client", "server"} {
		t.Run(side, func(t *testing.T) {
			f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
			p, clock := processorMail(t, MailBufferConfig{}, false, f)
			p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{SubjectPatterns: []string{"selected"}}))
			scope := mailScope(t, "mixed-control-"+side)
			clientParts := []string{"MAIL FROM:<selected@example.test>\r\n", "NOOP private-control\r\n", "DATA\r\n"}
			serverParts := []string{"250 sender\r\n", "250 private-control\r\n", "354 continue\r\n"}
			if side == "client" {
				clientParts = []string{strings.Join(clientParts, "")}
			} else {
				serverParts = []string{strings.Join(serverParts, "")}
			}
			client, server := uint32(100), uint32(40100)
			for i, text := range clientParts {
				p.ProcessPacket(processorMailPacket(t, scope, client, i == 0, text, clock.Now()))
				client += uint32(len(text))
				if i == 0 {
					client++
				}
			}
			for _, text := range serverParts {
				p.ProcessPacket(processorMailDirectionalPacket(t, scope, server, false, true, text, clock.Now()))
				server += uint32(len(text))
			}
			p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
			require.Eventually(t, func() bool { return p.GetBufferStats().AbortedSessions == 1 }, time.Second, time.Millisecond)
			require.Empty(t, f.results)
			require.EqualValues(t, 5, p.GetBufferStats().LostPackets)
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHunterMailOwnershipMetadataRemainsChargedDuringBlockedClose(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 8), entered: make(chan struct{}), release: make(chan struct{})}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	released := false
	defer func() {
		if !released {
			close(f.release)
		}
	}()
	scope := mailScope(t, "blocked-ownership-close")
	client := processorMailStartData(t, p, scope, 100, "MAIL FROM:<one@example.test>\r\nDATA\r\n", clock.Now())
	p.ProcessPacket(processorMailPacket(t, scope, client, false, "Subject: selected\r\n\r\nbody\r\n.\r\n", clock.Now()))
	select {
	case <-f.entered:
	case <-time.After(time.Second):
		t.Fatal("message handoff did not begin")
	}
	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }()
	require.Eventually(t, func() bool {
		p.ingress.Lock()
		defer p.ingress.Unlock()
		return p.closed
	}, time.Second, time.Millisecond)
	require.Positive(t, p.GetBufferStats().RetainedMetadataBytes)
	require.Positive(t, p.GetBufferStats().RetainedBytes)
	select {
	case <-closed:
		t.Fatal("close released a live forwarding owner")
	default:
	}
	close(f.release)
	released = true
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("close did not finish after the handoff released")
	}
	require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
	require.Zero(t, p.GetBufferStats().RetainedBytes)
	require.Zero(t, p.GetBufferStats().ActiveBuffers)
}
