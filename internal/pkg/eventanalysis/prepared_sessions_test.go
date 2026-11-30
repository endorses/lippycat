package eventanalysis

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func preparedSessionPacket(t *testing.T, info capture.PacketInfo, physical string) capture.PacketInfo {
	t.Helper()
	info.SourcePath = "same.pcapng"
	info.ObservationScope = preparedScope(t, "edge", "producer", physical, info.SourcePath)
	info.Provenance = &offline.PacketProvenance{EffectiveCapture: info.Packet.Metadata().CaptureInfo}
	info.ObservationTime, info.ObservationTimeKnown = info.Packet.Metadata().Timestamp, true
	return info
}

func sessionDomain(t *testing.T, r *Runtime, owner string, info capture.PacketInfo) clockdomain.Domain {
	t.Helper()
	physical, err := preparedOwner(info)
	require.NoError(t, err)
	session := r.preparedSessions[sha256.Sum256([]byte(owner))]
	require.NotNil(t, session)
	timeline := session.timelines[physicalReplayKey(physical)]
	require.NotNil(t, timeline)
	return timeline.domain
}

func TestPreparedSessionsShareRuntimeButSeparateClocksAndEOF(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 128)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	old, future := time.Unix(100, 0), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	payload := []byte("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nclose body")
	var first capture.PacketInfo
	for _, owner := range []string{"raw-session-a", "raw-session-b"} {
		at := old
		if owner == "raw-session-b" {
			at = future
		}
		for _, packet := range []capture.PacketInfo{tcpPacket(t, 80, 42000, 100, true, nil, at), tcpPacket(t, 80, 42000, 101, false, payload, at.Add(time.Second))} {
			info := preparedSessionPacket(t, packet, "same-physical-pass")
			if owner == "raw-session-a" {
				first = info
			}
			require.NoError(t, r.ObservePreparedPacketForOwner(owner, Source{}, info))
		}
	}
	a := sessionDomain(t, r, "raw-session-a", first)
	b := sessionDomain(t, r, "raw-session-b", first)
	require.NotEqual(t, a, b, "transport session ownership is independent of identical physical facts")
	require.Equal(t, 1, domainStreamCount(r, a), "future sibling cannot expire the retained historical prefix")
	require.Equal(t, 1, domainStreamCount(r, b))
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		observeDomainPacket(t, r, domain, tcpPacket(t, 80, 42000, 100, true, nil, future))
	}
	require.Len(t, r.activeTCPFlows, 4)
	require.NoError(t, r.FinishPreparedCaptureForOwner("raw-session-a"))
	require.Zero(t, domainStreamCount(r, a))
	require.Equal(t, 1, domainStreamCount(r, b))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Live))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Replay))
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	count, before := 0, len(sink.events)
	for _, event := range sink.events {
		if _, ok := event.(events.HTTPEvent); ok {
			count++
		}
	}
	sink.mu.Unlock()
	require.Equal(t, 1, count, "only the joined owner's close-delimited body completes")
	require.NoError(t, r.FinishPreparedCaptureForOwner("raw-session-a"))
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	require.Len(t, sink.events, before)
	sink.mu.Unlock()
	require.NoError(t, r.FinishPreparedCaptureForOwner("raw-session-b"))
	require.Empty(t, r.preparedSessions)
	r.Close()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestPreparedSessionNestedPhysicalClocksAndSharedStreamCapacity(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 128)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	r.cfg.MaxReassemblyStreams = 2
	first := preparedSessionPacket(t, tcpPacket(t, 42000, 443, 100, true, nil, time.Unix(100, 0)), "physical-a")
	second := preparedSessionPacket(t, tcpPacket(t, 42000, 443, 100, true, nil, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)), "physical-b")
	require.NoError(t, r.PreparePacketsForOwner("monitor", []capture.PacketInfo{first, second}))
	require.NoError(t, r.ObservePreparedPacketForOwner("monitor", Source{}, first))
	require.NoError(t, r.ObservePreparedPacketForOwner("monitor", Source{}, second))
	a, b := sessionDomain(t, r, "monitor", first), sessionDomain(t, r, "monitor", second)
	require.NotEqual(t, a, b)
	require.Equal(t, 1, domainStreamCount(r, a))
	require.Equal(t, 1, domainStreamCount(r, b))
	require.NoError(t, r.ObservePreparedPacketForOwner("another-custody-owner", Source{}, first))
	require.Len(t, r.activeTCPFlows, 2, "a new session cannot multiply the configured stream capacity")
	require.Positive(t, r.Stats().ReassemblyRejected)
	require.NoError(t, r.FinishPreparedCaptureForOwner("monitor"))
	require.Empty(t, r.activeTCPFlows)
	require.NoError(t, r.ObservePreparedPacketForOwner("another-custody-owner", Source{}, first))
	require.Len(t, r.activeTCPFlows, 1, "released shared capacity remains reusable")
}

func TestPreparedSessionMetadataAdmissionRollbackAndRefund(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 16)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	first := preparedOwnerPacket(t, "edge", "producer", "one", "one.pcap")
	second := preparedOwnerPacket(t, "edge", "producer", "two", "two.pcap")
	cost := preparedSessionBytes() + preparedTimelineBytes()
	r.reassemblyRetention.stats.Limit = cost
	require.NoError(t, r.CheckPreparedPacketsForOwner("owner", []capture.PacketInfo{first, second}))
	require.Empty(t, r.preparedSessions)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.ErrorContains(t, r.PreparePacketsForOwner("owner", []capture.PacketInfo{first, second}), "metadata limit")
	require.Empty(t, r.preparedSessions, "whole batch clock admission rolls back without touching existing owners")
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, r.PreparePacketsForOwner("owner", []capture.PacketInfo{first}))
	old := sessionDomain(t, r, "owner", first)
	require.Equal(t, cost, r.ReassemblyRetentionStats().Used)
	require.Error(t, r.PreparePacketsForOwner("sibling", []capture.PacketInfo{first}))
	require.Equal(t, old, sessionDomain(t, r, "owner", first))
	require.NoError(t, r.FinishPreparedCaptureForOwner("owner"))
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, r.PreparePacketsForOwner("owner", []capture.PacketInfo{first}))
	require.NotEqual(t, old, sessionDomain(t, r, "owner", first), "refunded descriptor reuse never reuses historical clock identity")
	r.Close()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestPreparedSessionMalformedBatchNeverBinds(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 16)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	first := preparedOwnerPacket(t, "edge", "producer", "one", "one.pcap")
	bad := first
	bad.ObservationTimeKnown = false
	require.Error(t, r.PreparePacketsForOwner("owner", []capture.PacketInfo{first, bad}))
	require.Error(t, r.ObservePreparedPacketForOwner("owner", Source{NodeID: string(make([]byte, 5000))}, first))
	require.Empty(t, r.preparedSessions)
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.Zero(t, r.Stats().Observed)
}

func TestPreparedSessionGlobalEOFAndCloseReleaseAllClockDescriptors(t *testing.T) {
	for _, closeRuntime := range []bool{false, true} {
		t.Run(map[bool]string{false: "EOF", true: "Close"}[closeRuntime], func(t *testing.T) {
			r, dispatcher, _ := testRuntime(t, 64)
			t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
			if r.dnsTunneling != nil {
				r.dnsTunneling.Stop()
			}
			detector := dns.DefaultTunnelingConfig()
			detector.DisableJanitor = true
			r.dnsTunneling = dns.NewTunnelingDetector(detector)
			for _, owner := range []string{"a", "b"} {
				info := preparedOwnerPacket(t, "edge", "producer", "physical", "file.pcap")
				require.NoError(t, r.ObservePreparedPacketForOwner(owner, Source{}, info))
				query, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 42000, 53, canonicalDNSPayload(t, 42, "query.test", false), info.ObservationTime)
				require.NoError(t, err)
				require.NoError(t, r.ObservePreparedPacketForOwner(owner, Source{}, preparedSessionPacket(t, query, "physical")))
			}
			require.Len(t, r.activeTCPFlows, 2)
			require.Equal(t, 2, r.Stats().DNS.Domains)
			require.Positive(t, r.ReassemblyRetentionStats().Used)
			if closeRuntime {
				r.Close()
			} else {
				r.EOF()
			}
			require.Empty(t, r.activeTCPFlows)
			require.Empty(t, r.preparedSessions)
			require.Zero(t, r.ReassemblyRetentionStats().Used)
			require.Empty(t, r.dhcp.Stats().Entries)
			require.Zero(t, r.Stats().DNS.Domains, "stopping a detector alone does not release its owned clock/evidence descriptors")
		})
	}
}

func TestPreparedSessionsDNSQueryAgeAndGlobalCount(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 64)
	t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	cfg := dns.CorrelationConfig{MaxPending: 2, MaxBytes: 1 << 20, MaxAge: 10 * time.Second}
	var err error
	r.dnsQueries, err = dns.NewCorrelator(cfg)
	require.NoError(t, err)
	policy := eventconfig.Default().EffectiveDNS()
	policy.Ports = []uint16{18053}
	r.cfg.Policy.DNS = &policy
	query := func(owner string, response bool, at time.Time) {
		from, to, sport, dport := "192.0.2.1", "192.0.2.53", uint16(42000), uint16(18053)
		if response {
			from, to, sport, dport = to, from, dport, sport
		}
		packet, err := eventfixture.NetworkDatagram(from, to, sport, dport, canonicalDNSPayload(t, 42, "query.test", response), at)
		require.NoError(t, err)
		require.NoError(t, r.ObservePreparedPacketForOwner(owner, Source{}, preparedSessionPacket(t, packet, "physical")))
	}
	old, future := time.Unix(100, 0), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	query("a", false, old)
	query("b", false, future)
	require.Equal(t, 2, r.Stats().DNSQueries.Pending)
	query("a", true, old.Add(time.Second))
	require.EqualValues(t, 1, r.Stats().DNSQueries.Correlated, "a future sibling must not expire a's actual captured question")
	query("c", false, future)
	query("d", false, old)
	require.LessOrEqual(t, r.Stats().DNSQueries.Entries, 2, "all replay owners retain one global query capacity")
	require.NoError(t, r.FinishPreparedCaptureForOwner("b"))
	require.NoError(t, r.FinishPreparedCaptureForOwner("c"))
	require.NoError(t, r.FinishPreparedCaptureForOwner("d"))
	require.Zero(t, r.Stats().DNSQueries.Pending)
}
