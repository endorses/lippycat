package eventanalysis

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/stretchr/testify/require"
)

func TestNativeLiveTCPConnectionDeadlineAndPhysicalSummary(t *testing.T) {
	for _, path := range []string{"packet", "envelopes"} {
		t.Run(path, func(t *testing.T) {
			r, dispatcher, sink := observationExpiryRuntime(t)
			// A SYN/ACK establishes the ordinary idle timeout, while the
			// unrelated half-open flow must terminate at the shorter deadline.
			r.cfg.Connections.HalfOpenTimeout = 250 * time.Millisecond
			var err error
			r.connections, err = conntrack.New(r.cfg.Connections)
			require.NoError(t, err)
			now := time.Time{}
			r.cfg.NativeLiveTCPRetention, r.cfg.LiveExpiry = true, true
			r.cfg.LiveExpiryNow = func() time.Time { return now }
			source := Source{NodeID: "edge", CaptureSource: "nic"}
			at := time.Unix(125000, 0)
			prefix, sequence := smtpIdlePrefix(t, at)
			prefix = append([]capture.PacketInfo{prefix[0], smtpParityPacket(t, true, 19999, true, "", at)}, prefix[1:]...)
			observeSMTPIdleInput(t, r, path, source, prefix)
			old := onlyApplicationStream(t, r).flowIdentity
			halfOpen := tcpPacket(t, 41000, 25, 125, true, nil, at.Add(24*time.Hour))
			observeSMTPIdleInput(t, r, path, source, []capture.PacketInfo{halfOpen})
			require.Empty(t, observationExpiryConnections(t, dispatcher, sink, 40000))

			start := now
			now = start.Add(r.cfg.Connections.HalfOpenTimeout - time.Nanosecond)
			r.expireIdle(now)
			require.Empty(t, observationExpiryConnections(t, dispatcher, sink, 41000))
			now = now.Add(time.Nanosecond)
			r.expireIdle(now)
			require.Len(t, observationExpiryConnections(t, dispatcher, sink, 41000), 1)
			require.Empty(t, observationExpiryConnections(t, dispatcher, sink, 40000))

			now = start.Add(r.cfg.Connections.IdleTimeout - time.Nanosecond)
			end := at.Add(-time.Second)
			tail := smtpParityPacket(t, false, sequence, false, ".\r\n", end)
			observeSMTPIdleInput(t, r, path, source, []capture.PacketInfo{tail})
			messages := smtpIdleMessages(t, dispatcher, sink)
			require.Len(t, messages, 1)
			require.Equal(t, old.UID, messages[0].Envelope().UID)
			require.Equal(t, end, messages[0].Envelope().Timestamp)
			deadline := now.Add(r.cfg.Connections.IdleTimeout)
			r.expireIdle(deadline.Add(-time.Nanosecond))
			require.Empty(t, observationExpiryConnections(t, dispatcher, sink, 40000))
			r.expireIdle(deadline)
			connections := observationExpiryConnections(t, dispatcher, sink, 40000)
			require.Len(t, connections, 1)
			summary := connections[0]
			require.Equal(t, old.UID, summary.Envelope().UID)
			require.Equal(t, "SMTP", summary.Service)
			require.Equal(t, end, summary.Envelope().Timestamp)
			require.Equal(t, 4*time.Second, summary.Duration)
			require.Equal(t, uint64(len(prefix)+1), summary.OriginPackets+summary.ResponsePackets)
		})
	}
}

func TestNativeLiveFlowIdentityCacheSurvivesSummaryEviction(t *testing.T) {
	at := time.Unix(243000, 0)
	t.Run("TCP", func(t *testing.T) { testNativeIdentityCache(t, tcpPacket(t, 40000, 65530, 5, false, nil, at), 40000) })
	t.Run("UDP", func(t *testing.T) { testNativeIdentityCache(t, observationExpiryPacket(t, 40000, at), 40000) })
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "ICMPv4", true: "ICMPv6"}[ipv6], func(t *testing.T) {
			original, flow := genericICMPEcho(t, ipv6, false, at)
			testNativeIdentityCache(t, original, flow.SourcePort)
		})
	}
}

func observeClockFlow(t *testing.T, r *Runtime, path string, source Source, packets ...capture.PacketInfo) {
	t.Helper()
	if path == "replay" {
		for _, info := range packets {
			info.SourcePath = "clock.pcapng"
			require.NoError(t, r.ObservePacket(source, info))
		}
		return
	}
	observePreusePackets(t, r, path, source, packets...)
}

func testNativeIdentityCache(t *testing.T, original capture.PacketInfo, sourcePort uint16) {
	t.Helper()
	r, dispatcher, sink := observationExpiryRuntime(t)
	// These inputs produce no parser owner. At one summary slot, a retired
	// flow's UID can only be recovered from the pooled reuse cache.
	r.cfg.Connections.MaxFlows = 1
	var err error
	r.connections, err = conntrack.New(r.cfg.Connections)
	require.NoError(t, err)
	r.cfg.NativeLiveTCPRetention, r.cfg.LiveExpiry = true, true
	now := time.Unix(20, 0)
	r.cfg.LiveExpiryNow = func() time.Time { return now }
	ci := original.Packet.Metadata()
	ci.CaptureLength, ci.Length = len(original.Packet.Data()), len(original.Packet.Data())
	at := ci.Timestamp
	source := Source{NodeID: "edge", CaptureSource: "same"}
	for _, path := range []string{"native", "captured_batch", "replay"} {
		observeClockFlow(t, r, path, source, original)
	}
	future := observationExpiryPacket(t, 45000, at.Add(24*time.Hour))
	observeClockFlow(t, r, "native", source, future)
	initial := observationExpiryConnections(t, dispatcher, sink, sourcePort)
	require.Len(t, initial, 3)
	require.Empty(t, r.activeTCPFlows)
	require.Equal(t, 1, r.connections.Stats().Depth)
	require.EqualValues(t, 3, r.connections.Stats().Evictions)
	require.NotEqual(t, initial[0].Envelope().UID, initial[1].Envelope().UID)
	require.NotEqual(t, initial[1].Envelope().UID, initial[2].Envelope().UID)
	require.NotEqual(t, initial[0].Envelope().UID, initial[2].Envelope().UID)
	require.NotEmpty(t, initial[2].Envelope().Provenance.InputFile)

	// A future local hardware timestamp cannot expire the transported cache
	// either. Only transported progress may retire its entry.
	observeClockFlow(t, r, "captured_batch", source, original, future)
	remote := observationExpiryConnections(t, dispatcher, sink, sourcePort)
	require.Len(t, remote, 4)
	require.Equal(t, initial[1].Envelope().UID, remote[3].Envelope().UID)
	now = now.Add(r.cfg.Flow.IdleTimeout - time.Nanosecond)
	observeClockFlow(t, r, "native", source, original)
	now = now.Add(time.Nanosecond) // make the capacity evictee deterministic within this clock
	observeClockFlow(t, r, "native", source, future)
	local := observationExpiryConnections(t, dispatcher, sink, sourcePort)
	require.Len(t, local, 5)
	require.Equal(t, initial[0].Envelope().UID, local[4].Envelope().UID)

	now = now.Add(r.cfg.Flow.IdleTimeout - time.Nanosecond)
	r.expireIdle(now)
	observeClockFlow(t, r, "native", source, original)
	now = now.Add(time.Nanosecond) // make the capacity evictee deterministic within this clock
	observeClockFlow(t, r, "native", source, future)
	expired := observationExpiryConnections(t, dispatcher, sink, sourcePort)
	require.Len(t, expired, 6)
	require.NotEqual(t, initial[0].Envelope().UID, expired[5].Envelope().UID)
	require.Equal(t, initial[0].Envelope().CommunityID, expired[5].Envelope().CommunityID)
	r.EOFDomain(clockdomain.Live)
	observeClockFlow(t, r, "replay", source, original)
	r.EOFDomain(clockdomain.Replay)
	final := observationExpiryConnections(t, dispatcher, sink, sourcePort)
	require.Len(t, final, 7)
	require.Equal(t, initial[2].Envelope().UID, final[6].Envelope().UID)
	require.Zero(t, r.connections.Stats().Depth)
	require.Zero(t, r.identity.Stats().Size)
}

func TestNativeLiveDatagramSummariesUseIndependentClocks(t *testing.T) {
	at := time.Unix(55500, 0)
	earlier := at.Add(-time.Second)
	t.Run("UDP", func(t *testing.T) {
		testDatagramSummaryClocks(t, observationExpiryPacket(t, 40000, at), observationExpiryPacket(t, 40000, earlier), 40000, false)
	})
	for _, ipv6 := range []bool{false, true} {
		t.Run(map[bool]string{false: "ICMPv4", true: "ICMPv6"}[ipv6], func(t *testing.T) {
			request, flow := genericICMPEcho(t, ipv6, false, at)
			reply, _ := genericICMPEcho(t, ipv6, true, earlier)
			testDatagramSummaryClocks(t, request, reply, flow.SourcePort, true)
		})
	}
}

func testDatagramSummaryClocks(t *testing.T, original, delayed capture.PacketInfo, sourcePort uint16, reversed bool) {
	t.Helper()
	r, d, sink := observationExpiryRuntime(t)
	r.cfg.NativeLiveTCPRetention, r.cfg.LiveExpiry = true, true
	now := time.Time{}
	r.cfg.LiveExpiryNow = func() time.Time { return now }
	source := Source{NodeID: "same", CaptureSource: "same"}
	at := original.Packet.Metadata().Timestamp
	earlier := delayed.Packet.Metadata().Timestamp
	future := observationExpiryPacket(t, 41000, at.Add(24*time.Hour))
	for _, path := range []string{"envelope_batch", "captured_batch", "replay"} {
		observeClockFlow(t, r, path, source, original)
	}
	observeClockFlow(t, r, "envelope_batch", source, future)
	require.Empty(t, observationExpiryConnections(t, d, sink, sourcePort))
	observeClockFlow(t, r, "captured_batch", source, future)
	summaries := observationExpiryConnections(t, d, sink, sourcePort)
	require.Len(t, summaries, 1)
	remote := summaries[0]
	require.EqualValues(t, 1, remote.OriginPackets)
	require.Equal(t, at, remote.Envelope().Timestamp)

	now = now.Add(r.cfg.Connections.IdleTimeout - time.Nanosecond)
	observeClockFlow(t, r, "envelope_batch", source, delayed)
	deadline := now.Add(r.cfg.Connections.IdleTimeout)
	r.expireIdle(deadline.Add(-time.Nanosecond))
	require.Len(t, observationExpiryConnections(t, d, sink, sourcePort), 1)
	r.expireIdle(deadline)
	summaries = observationExpiryConnections(t, d, sink, sourcePort)
	require.Len(t, summaries, 2)
	local := summaries[1]
	require.EqualValues(t, 2, local.OriginPackets+local.ResponsePackets)
	if reversed {
		require.EqualValues(t, 1, local.ResponsePackets)
	} else {
		require.Zero(t, local.ResponsePackets)
	}
	ipLength := func(info capture.PacketInfo) int {
		ip := info.Packet.NetworkLayer()
		return len(ip.LayerContents()) + len(ip.LayerPayload())
	}
	require.EqualValues(t, ipLength(original)+ipLength(delayed), local.OriginIPBytes+local.ResponseIPBytes)
	require.Equal(t, time.Second, local.Duration)
	require.Equal(t, earlier, local.Envelope().Timestamp)
	require.NotEqual(t, remote.Envelope().UID, local.Envelope().UID)
	require.Equal(t, remote.Envelope().CommunityID, local.Envelope().CommunityID)

	r.EOFDomain(clockdomain.Live)
	require.Len(t, observationExpiryConnections(t, d, sink, sourcePort), 2)
	r.EOFDomain(clockdomain.Replay)
	summaries = observationExpiryConnections(t, d, sink, sourcePort)
	require.Len(t, summaries, 3)
	replay := summaries[2]
	require.NotEmpty(t, replay.Envelope().Provenance.InputFile)
	require.Equal(t, at, replay.Envelope().Timestamp)
	require.EqualValues(t, 1, replay.OriginPackets)
	require.NotEqual(t, replay.Envelope().UID, local.Envelope().UID)
	require.NotEqual(t, replay.Envelope().UID, remote.Envelope().UID)
}
