package eventanalysis

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func smtpParityPacket(t *testing.T, server bool, seq uint32, syn bool, payload string, at time.Time) capture.PacketInfo {
	if !server {
		return tcpPacket(t, 40000, 25, seq, syn, []byte(payload), at)
	}
	info := tcpPacket(t, 25, 40000, seq, syn, []byte(payload), at)
	eth := info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	tcp := info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if syn {
		tcp.ACK = true
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = info.Packet.Metadata().CaptureInfo
	info.Packet = packet
	return info
}

func smtpSessionRuntime(t *testing.T) (*Runtime, func(bool, Source, string), func() []events.SMTPEvent) {
	t.Helper()
	r, d, sink := testRuntime(t, 128)
	r.cfg.IncludeEmailBodyPreview = true
	source := Source{NodeID: "smtp-session", CaptureSource: "mail", CaptureEpoch: "epoch", CaptureScope: events.CaptureScopeFull}
	at := time.Unix(31000, 0)
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, false, 1000, true, "", at)))
	seq := [2]uint32{1001, 20000}
	t.Cleanup(func() { r.EOF(); require.NoError(t, d.Close(context.Background())) })
	send := func(server bool, s Source, text string) {
		i := 0
		if server {
			i = 1
		}
		if s.NodeID == "" {
			s = source
		}
		require.NoError(t, r.ObservePacket(s, smtpParityPacket(t, server, seq[i], false, text, at)))
		seq[i] += uint32(len(text))
		at = at.Add(time.Second)
	}
	snapshot := func() []events.SMTPEvent {
		require.NoError(t, d.Flush(context.Background()))
		sink.mu.Lock()
		defer sink.mu.Unlock()
		var messages []events.SMTPEvent
		for _, event := range sink.events {
			if smtp, ok := event.(events.SMTPEvent); ok {
				messages = append(messages, smtp)
			}
		}
		return messages
	}
	return r, send, snapshot
}

func TestGeneralSMTPSessionCaptured354DotTransparencyFoldAndEnvelopeReset(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	send(false, Source{}, "MAIL FROM:<old@example.test>\r\nRCPT TO:<oldrcpt@example.test>\r\nRSET\r\nMAIL FROM:<new@example.test>\r\nRCPT TO:<newrcpt@example.test>\r\nDATA\r\n")
	send(true, Source{}, "250 old\r\n250 oldrcpt\r\n250 reset\r\n250 new\r\n250 newrcpt\r\n354 continue\r\n")
	send(false, Source{}, "Subject: folded\r\n\tcontinued\r\n\r\n..hidden\r\n...\r\n")
	for _, s := range r.activeTCPFlows {
		require.Equal(t, ".hidden\n..", smtpPreviewForTest(s))
		require.Equal(t, 11, s.smtpBodySize)
	}
	send(false, Source{}, ".\r\n")
	var complete []events.SMTPEvent
	for _, m := range snapshot() {
		if m.Subject != "" {
			complete = append(complete, m)
		}
	}
	require.Len(t, complete, 1)
	require.Equal(t, "folded continued", complete[0].Subject)
	require.Equal(t, "new@example.test", complete[0].MailFrom)
	require.Equal(t, []string{"newrcpt@example.test"}, complete[0].Recipients)
	require.Zero(t, r.Stats().ReassemblyAborts)
	for _, s := range r.activeTCPFlows {
		require.Empty(t, s.smtpEvidence)
		if s.reverse != nil {
			require.Empty(t, s.reverse.smtpEvidence)
		}
	}
}

func TestGeneralSMTPSessionRejectsPrematureBodyAndMalformedAuthorizingReply(t *testing.T) {
	for _, reply := range []string{"", "354X malformed\r\n", "354-more\r\n250 mismatch\r\n"} {
		t.Run(reply, func(t *testing.T) {
			r, send, snapshot := smtpSessionRuntime(t)
			send(false, Source{}, "DATA\r\n")
			if reply != "" {
				send(true, Source{}, reply)
			}
			send(false, Source{}, "Subject: forbidden\r\n\r\nbody\r\n.\r\n")
			require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
			for _, m := range snapshot() {
				require.Empty(t, m.Subject)
			}
		})
	}
}

func TestGeneralSMTPSessionRejectedDataAllowsFollowingResetAndTransaction(t *testing.T) {
	_, send, snapshot := smtpSessionRuntime(t)
	send(false, Source{}, "DATA\r\n")
	send(true, Source{}, "550 denied\r\n")
	send(false, Source{}, "RSET\r\nMAIL FROM:<fresh@example.test>\r\nDATA\r\n")
	send(true, Source{}, "250 reset\r\n250 sender\r\n354 continue\r\n")
	send(false, Source{}, "Subject: fresh\r\n\r\nnew\r\n.\r\n")
	found := false
	for _, m := range snapshot() {
		if m.Subject == "fresh" {
			found = true
			require.Equal(t, "fresh@example.test", m.MailFrom)
		}
	}
	require.True(t, found)
}

func TestGeneralSMTPSessionAuthorizingReplyProvenanceAndRawConflict(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(map[bool]string{false: "provenance", true: "retained_conflict"}[conflict], func(t *testing.T) {
			r, send, snapshot := smtpSessionRuntime(t)
			send(false, Source{}, "DATA\r\n")
			flagged := Source{NodeID: "smtp-session", CaptureSource: "mail", CaptureEpoch: "epoch", CaptureScope: events.CaptureScopeFiltered, Partial: true}
			first := "354-first\r\n"
			send(true, flagged, first)
			var s *applicationStream
			for _, stream := range r.activeTCPFlows {
				s = stream
			}
			require.NotNil(t, s)
			require.NotNil(t, s.reverse)
			require.Equal(t, first, string(s.reverse.smtpEvidence))
			if conflict {
				require.NoError(t, r.ObservePacket(flagged, smtpParityPacket(t, true, 20000, false, "354-FIRST\r\n", time.Unix(31002, 0))))
				require.True(t, s.integrityFailed)
				require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapEvents)
			} else {
				send(true, Source{}, "354 continue\r\n")
			}
			send(false, Source{}, "Subject: owned\r\n\r\nbody\r\n.\r\n")
			found := false
			for _, m := range snapshot() {
				if m.Subject == "owned" {
					found = true
					require.Equal(t, events.CaptureScopeFiltered, m.Envelope().CaptureScope)
					require.True(t, m.Envelope().Partial)
				}
			}
			require.Equal(t, !conflict, found)
		})
	}
}

func TestGeneralSMTPSessionAUTHAndStartTLSCannotInterpretOpaqueBytes(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	send(false, Source{}, "AUTH LOGIN\r\n")
	send(true, Source{}, "334 challenge\r\n")
	send(false, Source{}, "DATA\r\nMAIL FROM:<credential@example.test>\r\n")
	send(true, Source{}, "235 authenticated\r\n")
	send(false, Source{}, "STARTTLS\r\n")
	send(true, Source{}, "220 ready\r\n250 forged\r\n")
	send(false, Source{}, "MAIL FROM:<encrypted@example.test>\r\nDATA\r\nSubject: forbidden\r\n\r\nbody\r\n.\r\n")
	for _, m := range snapshot() {
		require.Empty(t, m.MailFrom)
		require.Empty(t, m.Subject)
	}
	require.Zero(t, r.Stats().ReassemblyAborts)
	for _, s := range r.activeTCPFlows {
		require.True(t, s.smtpControl.Opaque())
		require.Empty(t, s.buffer)
		if s.reverse != nil {
			require.Empty(t, s.reverse.buffer)
		}
	}
}

func TestGeneralSMTPSessionControlMetadataSharesOppositeFramingEnvelope(t *testing.T) {
	r, s, send := smtpOwnershipRuntime(t)
	// Do not use the valid-trace helper for these NOOPs: unanswered commands are
	// the control metadata whose live ownership the shared envelope must charge.
	s.reverse = &applicationStream{owner: s, runtime: r, buffer: make([]byte, maxReassembledApplicationBytes-200)}
	source := Source{NodeID: "node", CaptureSource: "smtp", CaptureEpoch: "generation"}
	_ = send
	for i := 0; i < 3; i++ {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, uint32(1001+i*6), false, []byte("NOOP\r\n"), time.Unix(12000, 0))))
	}
	require.False(t, s.integrityFailed)
	require.Equal(t, 192, s.smtpControl.ControlBytes())
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 25, 1019, false, []byte("NOOP\r\n"), time.Unix(12000, 0))))
	require.True(t, s.integrityFailed)
	require.Empty(t, s.reverse.buffer)
	require.Nil(t, s.smtpControl)
}

func TestGeneralSMTPSessionServerFirstDirectionAndOriginalEndpoints(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	defer func() { r.EOF(); require.NoError(t, d.Close(context.Background())) }()
	source := Source{NodeID: "server-first", CaptureScope: events.CaptureScopeFull}
	at := time.Unix(32000, 0)
	greeting := "220 ready\r\n"
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, true, 9000, true, greeting, at)))
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, false, 10000, false, "DATA\r\n", at.Add(time.Second))))
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, true, uint32(9001+len(greeting)), false, "354 continue\r\n", at.Add(2*time.Second))))
	require.NoError(t, r.ObservePacket(source, smtpParityPacket(t, false, 10006, false, "Subject: server-first\r\n\r\nbody\r\n.\r\n", at.Add(3*time.Second))))
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	found := false
	for _, event := range sink.events {
		if smtp, ok := event.(events.SMTPEvent); ok && smtp.Subject == "server-first" {
			found = true
			require.Equal(t, uint16(40000), smtp.Envelope().Flow.SourcePort)
			require.Equal(t, uint16(25), smtp.Envelope().Flow.DestinationPort)
		}
	}
	require.True(t, found)
}

func TestGeneralSMTPSessionReplyStartedBeforeDATAHasNoAuthority(t *testing.T) {
	r, send, snapshot := smtpSessionRuntime(t)
	send(true, Source{}, "3")
	send(false, Source{}, "DATA\r\n")
	send(true, Source{}, "54 continue\r\n")
	send(false, Source{}, "Subject: forbidden\r\n\r\nbody\r\n.\r\n")
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
	for _, m := range snapshot() {
		require.Empty(t, m.Subject)
	}
}

// Explicit hints exercise routing separately from the packet-local detector.
func smtpHintPacket(t *testing.T, r *Runtime, source Source, server bool, serverPort uint16, seq uint32, syn bool, payload, hint string) {
	t.Helper()
	info := smtpParityPacket(t, server, seq, syn, payload, time.Unix(33000, 0))
	eth := info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := info.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	tcp := info.Packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if server {
		tcp.SrcPort = layers.TCPPort(serverPort)
	} else {
		tcp.DstPort = layers.TCPPort(serverPort)
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(b.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	meta, _ := protocolmeta.EnrichForReassembly(packet)
	r.mu.Lock()
	_, err := r.observeCapturedWithHint(source, &data.CapturedPacket{Data: packet.Data(), TimestampNs: time.Unix(33000, 0).UnixNano(), LinkType: 1, CaptureLength: uint32(len(packet.Data())), OriginalLength: uint32(len(packet.Data())), Metadata: meta}, hint)
	r.mu.Unlock()
	require.NoError(t, err)
}

func TestGeneralSMTPSessionRoleAndImplicitTLSRouting(t *testing.T) {
	for _, tc := range []struct {
		name        string
		port        uint16
		syn         bool
		wantSubject bool
		wantAbort   bool
	}{
		{"custom SYN establishes role", 2025, true, true, false},
		{"custom hint without role unavailable", 2025, false, false, true},
		{"implicit TLS cannot parse SMTP looking bytes", 465, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, d, sink := testRuntime(t, 64)
			defer func() { r.EOF(); require.NoError(t, d.Close(context.Background())) }()
			source := Source{NodeID: "role", CaptureScope: events.CaptureScopeFull}
			seq := uint32(1000)
			if tc.syn {
				smtpHintPacket(t, r, source, false, tc.port, seq, true, "", "")
				seq++
			}
			smtpHintPacket(t, r, source, false, tc.port, seq, false, "DATA\r\n", "smtp")
			smtpHintPacket(t, r, source, true, tc.port, 2000, false, "354 continue\r\n", "smtp")
			smtpHintPacket(t, r, source, false, tc.port, seq+6, false, "Subject: role-complete\r\n\r\nbody\r\n.\r\n", "smtp")
			require.NoError(t, d.Flush(context.Background()))
			sink.mu.Lock()
			found := false
			for _, e := range sink.events {
				if m, ok := e.(events.SMTPEvent); ok {
					if tc.port == 465 {
						t.Errorf("implicit TLS emitted SMTP: %#v", m)
					}
					found = found || m.Subject == "role-complete"
				}
			}
			sink.mu.Unlock()
			require.Equal(t, tc.wantSubject, found)
			if tc.wantAbort {
				require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
			}
			if tc.port == 465 {
				for _, s := range r.activeTCPFlows {
					require.Nil(t, s.smtpControl)
				}
			}
		})
	}
}

func TestGeneralSMTPLateHintCannotReinterpretUnclassifiedControlBytes(t *testing.T) {
	for _, tc := range []struct {
		name, earlier, next string
		server              bool
	}{
		{"AUTH before hinted DATA", "AUTH LOGIN\r\n", "DATA\r\n", false},
		{"split initial DATA", "DA", "TA\r\n", false},
		{"earlier server reply", "354-earlier\r\n", "DATA\r\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, d, sink := testRuntime(t, 64)
			defer func() { r.EOF(); require.NoError(t, d.Close(context.Background())) }()
			source := Source{NodeID: "late-hint", CaptureScope: events.CaptureScopeFull}
			smtpHintPacket(t, r, source, false, 2025, 1000, true, "", "")
			client, server := uint32(1001), uint32(2000)
			seq := client
			if tc.server {
				seq = server
			}
			smtpHintPacket(t, r, source, tc.server, 2025, seq, false, tc.earlier, "")
			if tc.server {
				server += uint32(len(tc.earlier))
			} else {
				client += uint32(len(tc.earlier))
			}
			smtpHintPacket(t, r, source, false, 2025, client, false, tc.next, "smtp")
			client += uint32(len(tc.next))
			smtpHintPacket(t, r, source, true, 2025, server, false, "354 continue\r\n", "smtp")
			smtpHintPacket(t, r, source, false, 2025, client, false, "Subject: forbidden\r\n\r\nbody\r\n.\r\n", "smtp")
			require.NoError(t, d.Flush(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			for _, event := range sink.events {
				_, smtp := event.(events.SMTPEvent)
				require.False(t, smtp, "late hints cannot give earlier unknown bytes control semantics")
			}
			require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
		})
	}
}

func TestGeneralSMTPSessionHintCannotTakePendingHTTPBody(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	defer func() { r.EOF(); require.NoError(t, d.Close(context.Background())) }()
	source := Source{NodeID: "http", CaptureScope: events.CaptureScopeFull}
	body := "DATA\r\nSubject: cannot-be-mail\r\n\r\n.\r\n"
	head := "POST /mail HTTP/1.1\r\nHost: example.test\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	smtpHintPacket(t, r, source, false, 2025, 1000, true, "", "")
	smtpHintPacket(t, r, source, false, 2025, 1001, false, head, "http")
	smtpHintPacket(t, r, source, false, 2025, uint32(1001+len(head)), false, body, "smtp")
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	foundHTTP := false
	for _, e := range sink.events {
		switch e.(type) {
		case events.SMTPEvent:
			t.Fatal("HTTP body emitted SMTP")
		case events.HTTPEvent:
			foundHTTP = true
		}
	}
	require.True(t, foundHTTP)
	for _, s := range r.activeTCPFlows {
		require.Nil(t, s.smtpControl)
	}
}
