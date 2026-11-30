package eventanalysis

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestDNSLiveRetentionAcrossNativeTransportedAndReplay(t *testing.T) {
	const age = 10 * time.Second
	r, d, sink := dnsReassemblyRuntime(t, []uint16{18053}, age)
	var err error
	r.dnsQueries, err = dns.NewCorrelator(dns.CorrelationConfig{MaxPending: 3, MaxAge: age})
	require.NoError(t, err)
	now := time.Time{}
	r.cfg.NativeLiveTCPRetention, r.cfg.LiveExpiry = true, true
	r.cfg.LiveExpiryNow = func() time.Time { return now }
	source := Source{NodeID: "edge", CaptureSource: "shared"}
	at := time.Unix(100, 0)
	datagram := func(id uint16, response bool, stamp time.Time) capture.PacketInfo {
		from, to, sp, dp := "192.0.2.1", "192.0.2.53", uint16(41000), uint16(18053)
		if response {
			from, to, sp, dp = to, from, dp, sp
		}
		packet, err := eventfixture.NetworkDatagram(from, to, sp, dp, canonicalDNSPayload(t, id, "query.test", response), stamp)
		require.NoError(t, err)
		return packet
	}
	paths := []string{"envelope_batch", "captured_batch", "replay"}
	for _, path := range paths {
		observeClockFlow(t, r, path, source, datagram(7, false, at))
	}
	require.Equal(t, 3, r.Stats().DNSQueries.Pending)
	require.Zero(t, r.Stats().DNSQueries.Ambiguous)
	observeClockFlow(t, r, "replay", source, datagram(8, false, at))
	require.EqualValues(t, 1, r.Stats().DNSQueries.CapacityRefused, "all clocks share the same query table")

	// Neither explicit source progress nor a hardware timestamp moves the
	// local retention clock, advances its debounce, or expires remote history.
	r.ExpireDomain(at.Add(48*time.Hour), clockdomain.Live)
	jump := at.Add(24 * time.Hour)
	observeClockFlow(t, r, "native", source, datagram(88, true, jump))
	require.Equal(t, 3, r.Stats().DNSQueries.Pending)
	_, notices := dnsReassemblyOutput(t, d, sink)
	require.Len(t, notices, 3)
	now = now.Add(age - time.Nanosecond)
	r.expireIdle(now)
	for _, path := range paths {
		observeClockFlow(t, r, path, source, datagram(7, true, at.Add(25*time.Millisecond)))
	}
	require.EqualValues(t, 3, r.Stats().DNSQueries.Correlated)
	messages, notices := dnsReassemblyOutput(t, d, sink)
	require.Len(t, notices, 3)
	for _, message := range messages[len(messages)-3:] {
		require.Equal(t, 25*time.Millisecond, message.RTT)
		require.True(t, message.Envelope().Timestamp.Equal(at.Add(25*time.Millisecond)))
	}

	now = now.Add(time.Nanosecond)
	r.expireIdle(now)
	require.Equal(t, 2, r.Stats().DNSQueries.Entries, "the native query retires at equality while replay and the later transported progress retain theirs")
	observeClockFlow(t, r, "native", source, datagram(9, false, at.Add(-time.Hour)))
	_, notices = dnsReassemblyOutput(t, d, sink)
	require.Len(t, notices, 4)
	last := notices[3]
	require.True(t, at.Add(-time.Hour).Equal(last.Envelope().Timestamp))
	require.True(t, last.Evidence[0].Timestamp.Equal(last.Envelope().Timestamp))
	require.EqualValues(t, 4, last.DNS.Queries, "local detector evidence survived the hardware jump")
	observeClockFlow(t, r, "captured_batch", source, datagram(9, false, jump))
	observeClockFlow(t, r, "replay", source, datagram(9, false, jump))
	require.Equal(t, 3, r.Stats().DNSQueries.Pending)
	r.EOFDomain(clockdomain.Live)
	require.Equal(t, 1, r.Stats().DNSQueries.Pending)
	r.EOFDomain(clockdomain.Replay)
	require.Zero(t, r.Stats().DNSQueries.Entries)
}

func TestDNSLiveTCPGenerationRetiresOnlyItsOwnQuery(t *testing.T) {
	r, _, _, proofs := dnsCorrelationRuntime(t, false)
	now := time.Unix(10, 0)
	r.cfg.NativeLiveTCPRetention, r.cfg.LiveExpiry = true, true
	r.cfg.LiveExpiryNow = func() time.Time { return now }
	at := time.Unix(100, 0)
	src := Source{NodeID: "edge", CaptureEpoch: "epoch"}
	query := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
	response := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", true))
	dnsCorrelationTCP(t, r, src, true, 100, true, nil, at)
	dnsCorrelationTCP(t, r, src, true, 101, false, query, at)
	observeClockFlow(t, r, "captured_batch", src, observationExpiryPacket(t, 45000, at.Add(24*time.Hour)))
	require.Equal(t, 1, r.Stats().DNSQueries.Pending)
	dnsCorrelationTCP(t, r, src, false, 200, false, response, at.Add(4*time.Millisecond))
	require.Equal(t, dnsCorrelationProof{true, true, 4}, (*proofs)[1])
	dnsCorrelationTCP(t, r, src, true, 10000, true, nil, at.Add(time.Second))
	require.Zero(t, r.Stats().DNSQueries.Entries, "a replacement SYN retires the native TCP query generation")
}

func TestReplayDNSQueryWindowsUseFileProgressAndPhysicalRTT(t *testing.T) {
	const age = 10 * time.Second
	r, dispatcher, sink := dnsReassemblyRuntime(t, []uint16{18053}, age)
	var err error
	r.dnsQueries, err = dns.NewCorrelator(dns.CorrelationConfig{MaxAge: age})
	require.NoError(t, err)
	base := time.Unix(100, 0)
	source := Source{NodeID: "edge", CaptureSource: "file"}
	query := func(id uint16, response bool, seconds int) {
		t.Helper()
		from, to, sp, dp := "192.0.2.1", "192.0.2.53", uint16(41000), uint16(18053)
		if response {
			from, to, sp, dp = to, from, dp, sp
		}
		packet, err := eventfixture.NetworkDatagram(from, to, sp, dp, canonicalDNSPayload(t, id, "clock.test", response), base.Add(time.Duration(seconds)*time.Second))
		require.NoError(t, err)
		observeClockFlow(t, r, "replay", source, packet)
	}
	progress := func(seconds int) {
		observeClockFlow(t, r, "replay", source, preuseUnrelatedPacket(t, base.Add(time.Duration(seconds)*time.Second)))
	}
	query(1, false, 0)
	progress(8)
	query(1, false, 5) // Duplicate ownership must remain ambiguous.
	query(2, false, 5)
	query(3, false, 5)
	progress(16)
	query(1, false, 16)
	query(1, true, 17)
	query(2, true, 12) // Within the pass window; the wire RTT is seven seconds.
	observations, _ := dnsReassemblyOutput(t, dispatcher, sink)
	require.Len(t, observations, 7)
	require.Zero(t, observations[5].RTT)
	require.Equal(t, 7*time.Second, observations[6].RTT)
	require.True(t, base.Add(12*time.Second).Equal(observations[6].Envelope().Timestamp))
	progress(18)
	query(3, true, 14)
	query(3, false, 5) // Too old to recreate the expired request.
	require.EqualValues(t, 1, r.Stats().DNSQueries.Correlated)
	require.Zero(t, r.Stats().DNSQueries.Pending)
}
