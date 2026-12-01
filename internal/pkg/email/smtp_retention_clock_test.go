//go:build hunter || all

package email

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type smtpRetentionTestClock struct {
	calls   atomic.Int64
	tickers chan chan time.Time
}

func (c *smtpRetentionTestClock) Now() time.Time {
	c.calls.Add(1)
	return time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
}
func (c *smtpRetentionTestClock) NewTicker(time.Duration) pipeline.Ticker {
	ch := make(chan time.Time)
	if c.tickers != nil {
		c.tickers <- ch
	}
	return &processorMailTicker{ch}
}

func TestMailStoreClockAcceptsFirstKnownZeroAndPreYearOne(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			store := mailStore(t, MailBufferConfig{IdleTimeout: time.Minute})
			session := store.Open(MailSessionKey{Scope: mailScope(t, "early"), Flow: "flow"}, at)
			require.NotNil(t, session)
			require.True(t, store.watermarkKnown)
			require.True(t, at.Equal(session.last))
			store.Expire(at.Add(time.Minute - time.Nanosecond))
			require.Equal(t, 1, store.Stats().ActiveBuffers)
			store.Expire(at.Add(time.Minute))
			require.Zero(t, store.Stats().ActiveBuffers)
			require.EqualValues(t, 1, store.Stats().ExpiredSessions)
		})
	}
}

func TestSMTPReplayUsesEffectiveClockWithoutRewritingPhysicalOriginals(t *testing.T) {
	clock := &smtpRetentionTestClock{}
	forwarder := &processorMailForwarder{results: make(chan processorMailResult, 32)}
	p, err := newEmailPacketProcessor(context.Background(), forwarder, nil, SMTPStreamFactoryConfig{HunterBuffer: MailBufferConfig{IdleTimeout: time.Minute}}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, p.AdvanceReplayObservation(at))
	require.True(t, p.highWaterKnown)
	scope := mailScope(t, "replay-effective")
	first := processorMailPacket(t, scope, 100, true, "MAIL FROM:<a@example.test>\r\n", at.Add(-time.Hour))
	first.SourcePath = "clock.pcap"
	first.ObservationTime, first.ObservationTimeKnown = at, true
	original := append([]byte(nil), first.Packet.Data()...)
	physical := first.Packet.Metadata().Timestamp
	p.ProcessPacket(first)
	require.Len(t, p.generations, 1)
	var generation *hunterMailGeneration
	for _, g := range p.generations {
		generation = g
	}
	generation.mu.Lock()
	require.True(t, at.Equal(generation.last))
	require.True(t, physical.Equal(generation.created[0]), "generation evidence uses original physical time")
	generation.mu.Unlock()
	require.NoError(t, p.AdvanceReplayObservation(at.Add(30*time.Second)))
	generation.mu.Lock()
	ended := generation.ended
	generation.mu.Unlock()
	require.False(t, ended, "raw timestamp regression must not expire a fresh native retention owner")
	require.Equal(t, 1, p.GetBufferStats().ActiveBuffers)
	second := processorMailPacket(t, scope, 101+uint32(len("MAIL FROM:<a@example.test>\r\n")), false, "NOOP\r\n", physical.Add(-time.Second))
	second.SourcePath = "clock.pcap"
	second.ObservationTime, second.ObservationTimeKnown = at.Add(30*time.Second), true
	p.ProcessPacket(second)
	generation.mu.Lock()
	ended = generation.ended
	generation.mu.Unlock()
	require.False(t, ended, "the next native assembly must use effective clock too")
	require.True(t, at.Add(30*time.Second).Equal(p.highWater))
	require.NoError(t, p.AdvanceReplayObservation(at.Add(29*time.Second)))
	require.True(t, at.Add(30*time.Second).Equal(p.highWater), "regressed progress cannot regress retention")
	require.Equal(t, original, first.Packet.Data())
	require.True(t, physical.Equal(first.Packet.Metadata().Timestamp))
	require.EqualValues(t, 0, clock.calls.Load(), "replay never samples the live retention clock")
	require.NoError(t, p.AdvanceReplayObservation(at.Add(90*time.Second)))
	require.EqualValues(t, 1, p.GetBufferStats().ExpiredSessions, "filtered EOF progress expires at exact idle deadline")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.FinishCapture(ctx))
	require.Zero(t, p.GetBufferStats().ActiveBuffers)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
	require.Error(t, p.AdvanceReplayObservation(at.Add(time.Hour)))
}

func TestSMTPReplayProgressRejectsMixedLiveLifetime(t *testing.T) {
	forwarder := &processorMailForwarder{results: make(chan processorMailResult, 32)}
	p, clock := processorMail(t, MailBufferConfig{}, false, forwarder)
	info := processorMailPacket(t, mailScope(t, "live-only"), 100, true, "", time.Time{})
	p.ProcessPacket(info)
	require.False(t, p.offline)
	require.True(t, p.store.watermark.Equal(clock.Now()), "live source retains injected-clock default")
	before := p.store.Stats()
	require.ErrorContains(t, p.AdvanceReplayObservation(time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)), "mix live and replay")
	require.False(t, p.offline)
	after := p.GetBufferStats()
	require.Equal(t, before.ActiveBuffers, after.ActiveBuffers)
	require.Equal(t, before.RejectedPackets, after.RejectedPackets)
	require.Equal(t, before.LostPackets, after.LostPackets)
	require.EqualValues(t, 1, forwarder.lossReports.Load())
	require.Zero(t, forwarder.losses.Load())
	p.Close()
}

func TestSMTPReplayMaintenanceTicksDoNotSampleWallClock(t *testing.T) {
	clock := &smtpRetentionTestClock{tickers: make(chan chan time.Time, 2)}
	p, err := newEmailPacketProcessor(context.Background(), &processorMailForwarder{results: make(chan processorMailResult, 32)}, nil, SMTPStreamFactoryConfig{}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	var tickers []chan time.Time
	for len(tickers) < 2 {
		select {
		case ticker := <-clock.tickers:
			tickers = append(tickers, ticker)
		case <-time.After(5 * time.Second):
			t.Fatal("maintenance tickers did not start")
		}
	}
	// Before the first source record, neither maintenance owner may claim wall
	// time and prevent a subsequent pre-year-one replay from establishing time.
	for _, ticker := range tickers {
		ticker <- time.Now()
	}
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, p.AdvanceReplayObservation(at))
	info := processorMailPacket(t, mailScope(t, "paused-replay"), 100, true, "", at)
	info.SourcePath = "paused.pcap"
	info.ObservationTime, info.ObservationTimeKnown = at, true
	p.ProcessPacket(info)
	before := clock.calls.Load()
	for _, ticker := range tickers {
		ticker <- time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	// A successful unbuffered send means each select chose the ticker case.
	// Cancellation then joins those selected cases before assertions.
	p.cancel()
	p.workers.Wait()
	require.Equal(t, before, clock.calls.Load(), "active Replay maintenance must not sample wall time")
	require.Zero(t, p.GetBufferStats().ExpiredSessions)
	p.store.mu.Lock()
	storedAt := p.store.watermark
	p.store.mu.Unlock()
	require.True(t, at.Equal(storedAt))
}

func TestSMTPReplayForwardingKeepsPhysicalTimeAlongsideRetentionSidecar(t *testing.T) {
	clock := &smtpRetentionTestClock{}
	forwarder := &processorMailForwarder{results: make(chan processorMailResult, 32)}
	p, err := newEmailPacketProcessor(context.Background(), forwarder, nil, SMTPStreamFactoryConfig{}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	scope := mailScope(t, "forward-physical")
	physical := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	effective := physical.Add(time.Hour)
	byBytes := make(map[string]time.Time)
	feed := func(info capture.PacketInfo) {
		info.SourcePath = "physical.pcap"
		info.ObservationTime, info.ObservationTimeKnown = effective, true
		byBytes[string(info.Packet.Data())] = info.Packet.Metadata().Timestamp
		p.ProcessPacket(info)
	}
	commands := "MAIL FROM:<a@example.test>\r\nRCPT TO:<b@example.test>\r\nDATA\r\n"
	feed(processorMailPacket(t, scope, 100, true, commands, physical))
	feed(processorMailDirectionalPacket(t, scope, 40100, false, true, "250 OK\r\n250 OK\r\n354 continue\r\n", physical.Add(time.Second)))
	feed(processorMailPacket(t, scope, 101+uint32(len(commands)), false, "Subject: selected\r\n\r\nbody\r\n.\r\n", physical.Add(-time.Second)))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.FinishCapture(ctx))
	require.NotEmpty(t, forwarder.results)
	for len(forwarder.results) > 0 {
		result := <-forwarder.results
		at, found := byBytes[string(result.info.Packet.Data())]
		require.True(t, found)
		require.True(t, at.Equal(result.info.Packet.Metadata().Timestamp))
		require.Equal(t, "selected", result.metadata.Email.Subject)
	}
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedMetadataBytes)
}

// The server SYN-ACK may be the first observed half. A later opening client
// SYN then needs physical freshness evidence as well as a different ACK edge.
func TestSMTPFailedGenerationPhysicalTimeKnownness(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		at                     time.Time
		replay, missing, equal bool
		wantReplacement        bool
	}{
		{name: "known Go-zero older", replay: true},
		{name: "known year-zero older", at: time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), replay: true},
		{name: "known Go-zero equal", replay: true, equal: true, wantReplacement: true},
		{name: "synthetic zero unavailable", replay: true, missing: true, wantReplacement: true},
		{name: "legacy live zero unavailable", wantReplacement: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := processorMail(t, MailBufferConfig{}, false, &processorMailForwarder{results: make(chan processorMailResult, 32)})
			scope := mailScope(t, tc.name)
			peerAt := tc.at.Add(time.Second)
			if tc.equal {
				peerAt = tc.at
			}
			peer := processorMailDirectionalPacket(t, scope, 400, true, true, "", peerAt)
			// Serialize a real passive SYN-ACK, including a known ACK edge which
			// cannot be matched by the subsequent client SYN.
			ip := peer.Packet.NetworkLayer().(*layers.IPv4)
			tcp := peer.Packet.TransportLayer().(*layers.TCP)
			tcp.ACK, tcp.Ack = true, 501
			require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
			b := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp))
			ci := peer.Packet.Metadata().CaptureInfo
			peer.Packet = gopacket.NewPacket(b.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
			peer.Packet.Metadata().CaptureInfo = ci
			if tc.replay {
				peer.SourcePath = "freshness.pcap"
			}
			peer.ObservationTime, peer.ObservationTimeKnown = peerAt, true
			peerBytes := append([]byte(nil), peer.Packet.Data()...)
			p.ProcessPacket(peer)
			require.Len(t, p.generations, 1)
			var old *hunterMailGeneration
			for _, g := range p.generations {
				old = g
			}
			old.mu.Lock()
			require.True(t, old.ackKnown[0])
			require.True(t, old.createdKnown[0])
			require.False(t, old.firstKnown[1])
			old.mu.Unlock()
			p.store.Abort(old.session, "ownership_limit")
			old.mu.Lock()
			require.True(t, old.barrier)
			old.mu.Unlock()
			candidate := processorMailPacket(t, scope, 900, true, "", tc.at)
			if tc.replay {
				candidate.SourcePath = "freshness.pcap"
			}
			if tc.missing {
				candidate.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
			}
			candidate.ObservationTime, candidate.ObservationTimeKnown = peerAt, true
			candidateBytes := append([]byte(nil), candidate.Packet.Data()...)
			p.ProcessPacket(candidate)
			p.generationsMu.Lock()
			current := p.generations[old.session.Key()]
			p.generationsMu.Unlock()
			if tc.wantReplacement {
				require.NotNil(t, current)
				require.NotSame(t, old, current)
			} else {
				require.Same(t, old, current)
			}
			require.Equal(t, peerBytes, peer.Packet.Data())
			require.True(t, peerAt.Equal(peer.Packet.Metadata().Timestamp))
			require.Equal(t, candidateBytes, candidate.Packet.Data())
			require.True(t, tc.at.Equal(candidate.Packet.Metadata().Timestamp))
		})
	}
}

func TestSMTPPeriodicWakeUsesLiveObservationTimeWithoutNewPackets(t *testing.T) {
	scheduler := &smtpRetentionTestClock{tickers: make(chan chan time.Time, 2)}
	live := &processorMailClock{now: time.Unix(100, 0)}
	forwarder := &processorMailForwarder{results: make(chan processorMailResult, 32)}
	p, err := newEmailPacketProcessor(t.Context(), forwarder, nil, SMTPStreamFactoryConfig{HunterBuffer: MailBufferConfig{IdleTimeout: time.Minute}, LiveObservationNow: live.Now}, scheduler)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	info := mailStorePacket("retained")
	p.ProcessPacket(info)
	// This pending store entry has no TCP worker that could also retire it.
	session := p.store.Open(MailSessionKey{Scope: mailScope(t, "idle-live"), Flow: "flow"}, live.Now())
	require.NotNil(t, session)
	require.True(t, p.store.Buffer(session, info, live.Now()))
	require.Equal(t, 1, p.GetBufferStats().ActiveBuffers)
	var tickers []chan time.Time
	for len(tickers) < 2 {
		select {
		case ticker := <-scheduler.tickers:
			tickers = append(tickers, ticker)
		case <-time.After(time.Second):
			t.Fatal("mail wakeup workers did not start")
		}
	}
	wake := func() {
		for _, ticker := range tickers {
			// The second unbuffered tick joins processing of the first.
			for range 2 {
				select {
				case ticker <- time.Unix(9000000, 0):
				case <-time.After(time.Second):
					t.Fatal("mail wakeup worker stopped")
				}
			}
		}
	}
	live.advance(time.Minute - time.Nanosecond)
	wake()
	require.Equal(t, 1, p.GetBufferStats().ActiveBuffers)
	live.advance(time.Nanosecond)
	wake()
	require.Zero(t, p.GetBufferStats().ActiveBuffers)
	require.EqualValues(t, 1, p.GetBufferStats().ExpiredSessions)
	require.Zero(t, scheduler.calls.Load(), "scheduler provides wakeups only")
}
