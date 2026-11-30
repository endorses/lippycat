package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/stretchr/testify/require"
)

func smtpIdlePrefix(t *testing.T, at time.Time) ([]capture.PacketInfo, uint32) {
	t.Helper()
	command := "MAIL FROM:<old@example.test>\r\nDATA\r\n"
	body := "Subject: expired\r\n\r\nbody\r\n"
	sequence := uint32(1001 + len(command))
	return []capture.PacketInfo{
		smtpParityPacket(t, false, 1000, true, "", at),
		smtpParityPacket(t, false, 1001, false, command, at.Add(time.Second)),
		smtpParityPacket(t, true, 20000, false, "250 sender\r\n354 continue\r\n", at.Add(2*time.Second)),
		smtpParityPacket(t, false, sequence, false, body, at.Add(3*time.Second)),
	}, sequence + uint32(len(body))
}

func smtpIdleMessages(t *testing.T, d *events.Dispatcher, sink *memorySink) []events.SMTPEvent {
	t.Helper()
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var messages []events.SMTPEvent
	for _, event := range sink.events {
		if message, ok := event.(events.SMTPEvent); ok && message.Subject != "" {
			messages = append(messages, message)
		}
	}
	return messages
}

func observeSMTPIdleInput(t *testing.T, r *Runtime, path string, source Source, packets []capture.PacketInfo) {
	t.Helper()
	for _, packet := range packets {
		packet.Packet.Metadata().CaptureLength = len(packet.Packet.Data())
		packet.Packet.Metadata().Length = len(packet.Packet.Data())
	}
	switch path {
	case "captured batch":
		wire := make([]*data.CapturedPacket, len(packets))
		for i, packet := range packets {
			wire[i] = dnsReassemblyCaptured(packet, "smtp")
		}
		accepted, err := r.ObserveCapturedAccepted(source, wire)
		require.NoError(t, err)
		require.Len(t, accepted, len(packets))
		for _, present := range accepted {
			require.True(t, present)
		}
	case "packet", "packet replay", "packet progress":
		for _, packet := range packets {
			if path == "packet replay" {
				packet.SourcePath = "smtp-idle.pcapng"
			}
			if path == "packet progress" {
				packet.ObservationTime, packet.ObservationTimeKnown = packet.Packet.Metadata().Timestamp, true
			}
			require.NoError(t, r.ObservePacket(source, packet))
		}
	case "envelopes", "envelopes replay":
		kind := pipeline.SourceLiveCapture
		if path == "envelopes replay" {
			kind = pipeline.SourcePCAPReplay
		}
		envelopes := make([]*pipeline.PacketEnvelope, len(packets))
		for i, packet := range packets {
			envelopes[i] = captureadapter.FromPacketInfo(packet, kind)
		}
		require.NoError(t, r.ObserveEnvelopes(source, envelopes))
	default:
		t.Fatalf("unknown SMTP idle observation path %q", path)
	}
}

func TestSMTPIdleRetiresBeforeContinuationAcrossObservationPaths(t *testing.T) {
	for _, path := range []string{"captured batch", "packet", "packet replay", "packet progress", "envelopes", "envelopes replay"} {
		for _, boundary := range []struct {
			name     string
			delta    time.Duration
			complete bool
		}{{"before deadline", -time.Nanosecond, true}, {"exact deadline", 0, false}, {"after deadline", time.Nanosecond, false}} {
			t.Run(path+"/"+boundary.name, func(t *testing.T) {
				r, d, sink := testRuntime(t, 128)
				t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
				at := time.Unix(81000, 0)
				packets, sequence := smtpIdlePrefix(t, at)
				end := at.Add(3*time.Second + r.cfg.Connections.IdleTimeout + boundary.delta)
				packets = append(packets, smtpParityPacket(t, false, sequence, false, ".\r\n", end))
				source := Source{NodeID: "smtp-idle", CaptureEpoch: "capture", CaptureSource: "physical", CaptureScope: events.CaptureScopeFull}
				// The transported/envelope cases contain the complete exchange in
				// one API call. An end-of-batch sweep is too late to fence its DATA.
				observeSMTPIdleInput(t, r, path, source, packets)
				messages := smtpIdleMessages(t, d, sink)
				if boundary.complete {
					require.Len(t, messages, 1)
					require.Equal(t, "expired", messages[0].Subject)
					require.Equal(t, "old@example.test", messages[0].MailFrom)
					require.True(t, end.Equal(messages[0].Envelope().Timestamp), "expiry progress must not rewrite captured event time")
				} else {
					require.Empty(t, messages, "a continuation cannot complete a transaction whose idle deadline already passed")
				}
				r.EOF()
				require.Empty(t, r.activeTCPFlows)
				require.Zero(t, r.ReassemblyRetentionStats().Used)
			})
		}
	}
}

func TestSMTPIdleBackwardContinuationCannotRecoverExpiredAuthority(t *testing.T) {
	for _, path := range []string{"captured batch", "packet", "envelopes"} {
		t.Run(path, func(t *testing.T) {
			r, d, sink := testRuntime(t, 128)
			t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
			at := time.Unix(82000, 0)
			source := Source{NodeID: "smtp-backward", CaptureEpoch: "capture", CaptureSource: "physical"}
			prefix, sequence := smtpIdlePrefix(t, at)
			observeSMTPIdleInput(t, r, path, source, prefix)
			old := onlyApplicationStream(t, r)
			require.Positive(t, len(old.smtpEvidence))
			future := at.Add(3*time.Second + r.cfg.Connections.IdleTimeout)
			// An unrelated valid SYN advances the same analysis clock. The next
			// record goes backwards, before the old transaction's deadline.
			progress := tcpPacket(t, 45000, 80, 500, true, nil, future)
			continuation := smtpParityPacket(t, false, sequence, false, ".\r\n", at.Add(4*time.Second))
			observeSMTPIdleInput(t, r, path, source, []capture.PacketInfo{progress, continuation})
			require.True(t, old.completed)
			require.Empty(t, old.smtpEvidence)
			require.Nil(t, old.smtpControl)
			require.Empty(t, smtpIdleMessages(t, d, sink))
			r.EOF()
			require.Zero(t, r.ReassemblyRetentionStats().Used)
		})
	}
}

func TestNativeLiveTCPRetentionSeparatesHardwareTimeFromIdleExpiry(t *testing.T) {
	for _, path := range []string{"packet", "envelopes"} {
		for _, deadline := range []string{"before", "preuse", "idle"} {
			t.Run(path+"/"+deadline, func(t *testing.T) {
				r, d, sink := testRuntime(t, 128)
				t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
				now := time.Time{}
				r.cfg.NativeLiveTCPRetention = true
				r.cfg.LiveExpiry = true
				r.cfg.LiveExpiryNow = func() time.Time { return now }
				at := time.Unix(82000, 0)
				source := Source{NodeID: "edge", CaptureSource: "physical", CaptureEpoch: "capture"}
				prefix, seq := smtpIdlePrefix(t, at)
				observeSMTPIdleInput(t, r, path, source, prefix)
				owner := onlyApplicationStream(t, r)
				require.NotEmpty(t, owner.smtpEvidence)
				uid := owner.flowIdentity.UID
				future := observationExpiryPacket(t, 41000, at.Add(24*time.Hour))
				observeSMTPIdleInput(t, r, path, source, []capture.PacketInfo{future})
				require.False(t, owner.completed, "unrelated capture timestamp cannot age the native owner")
				now = now.Add(r.cfg.Connections.IdleTimeout)
				if deadline == "before" {
					now = now.Add(-time.Nanosecond)
				}
				if deadline == "idle" {
					r.expireIdle(now)
					require.True(t, owner.completed)
					require.Zero(t, r.ReassemblyRetentionStats().Used)
				}
				end := at.Add(4 * time.Second)
				tail := smtpParityPacket(t, false, seq, false, ".\r\n", end)
				observeSMTPIdleInput(t, r, path, source, []capture.PacketInfo{tail})
				messages := smtpIdleMessages(t, d, sink)
				if deadline == "before" {
					require.Len(t, messages, 1)
					require.Equal(t, "expired", messages[0].Subject)
					require.Equal(t, uid, messages[0].Envelope().UID)
					require.True(t, end.Equal(messages[0].Envelope().Timestamp))
				} else {
					require.True(t, owner.completed)
					require.Empty(t, owner.smtpEvidence)
					require.Empty(t, messages)
				}
				r.EOF()
				require.Zero(t, r.ReassemblyRetentionStats().Used)
			})
		}
	}
}

func TestNativeLiveTCPRetentionMixedRuntimeUsesIndependentTCPClocks(t *testing.T) {
	r, d, sink := testRuntime(t, 128)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	now := time.Unix(10, 0)
	r.cfg.NativeLiveTCPRetention = true
	r.cfg.LiveExpiry = true
	r.cfg.LiveExpiryNow = func() time.Time { return now }
	at := time.Unix(90000, 0)
	source := Source{NodeID: "edge", CaptureSource: "identical", CaptureEpoch: "capture"}
	prefix, seq := smtpIdlePrefix(t, at)
	for _, path := range []string{"packet", "captured batch", "packet replay"} {
		observeSMTPIdleInput(t, r, path, source, prefix)
	}
	require.Len(t, r.activeTCPFlows, 3, "clock owners share capacity but cannot contribute to another stream")
	identities := make(map[string]bool)
	for _, owner := range r.activeTCPFlows {
		require.NotEmpty(t, owner.flowIdentity.UID)
		identities[owner.flowIdentity.UID] = true
	}
	require.Len(t, identities, 3, "the per-owner UID must also isolate the trackable TCP summary")
	future := observationExpiryPacket(t, 41000, at.Add(24*time.Hour))
	observeSMTPIdleInput(t, r, "packet", source, []capture.PacketInfo{future})
	require.Len(t, r.activeTCPFlows, 3)
	observeSMTPIdleInput(t, r, "captured batch", source, []capture.PacketInfo{future})
	require.Len(t, r.activeTCPFlows, 2, "remote progress expires only the transported stream")
	r.expireIdle(now.Add(r.cfg.Connections.IdleTimeout))
	require.Len(t, r.activeTCPFlows, 1, "remote and local idle maintenance must leave paused replay intact")
	tail := smtpParityPacket(t, false, seq, false, ".\r\n", at.Add(4*time.Second))
	observeSMTPIdleInput(t, r, "packet replay", source, []capture.PacketInfo{tail})
	require.Len(t, smtpIdleMessages(t, d, sink), 1)
	r.EOF()
	summaries := make(map[string]events.ConnEvent)
	for _, event := range parserIdentityEvents(t, d, sink) {
		if conn, ok := event.(events.ConnEvent); ok && conn.Envelope().Flow.Protocol == 6 {
			summaries[conn.Envelope().UID] = conn
		}
	}
	require.Len(t, summaries, 3)
	for uid := range identities {
		conn, found := summaries[uid]
		require.True(t, found)
		wantPackets := uint64(len(prefix))
		if conn.Envelope().Provenance.InputFile != "" {
			wantPackets++
			require.Equal(t, "SMTP", conn.Service)
		}
		require.Equal(t, wantPackets, conn.OriginPackets+conn.ResponsePackets)
	}
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}
