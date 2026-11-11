package eventanalysis

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/inventory"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func observeDomainPacket(t *testing.T, r *Runtime, domain clockdomain.Domain, info capture.PacketInfo) {
	t.Helper()
	envelope := nativeTimeEnvelope(info, false)
	if domain == clockdomain.Live {
		envelope.Source.Kind = pipeline.SourceLiveCapture
	}
	require.NoError(t, r.ObserveEnvelopes(Source{NodeID: "mixed-edge", CaptureSource: "mixed-source"}, []*pipeline.PacketEnvelope{envelope}))
}
func domainStreamCount(r *Runtime, domain clockdomain.Domain) int {
	count := 0
	for _, stream := range r.activeTCPFlows {
		if stream.domain == domain {
			count++
		}
	}
	return count
}

func TestClockDomainLiveIdleTickLeavesPausedReplayTCPAndConnection(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	t.Cleanup(r.Close)
	r.cfg.LiveExpiry = true
	received := time.Unix(1000, 0)
	r.cfg.Now = func() time.Time { return received }
	replayAt := time.Time{}
	liveAt := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	// Identical transport tuples and supplied provenance still own distinct
	// identities/assembler connections because their expiry clocks differ.
	observeDomainPacket(t, r, clockdomain.Replay, tcpPacket(t, 42000, 443, 100, true, nil, replayAt))
	observeDomainPacket(t, r, clockdomain.Live, tcpPacket(t, 42000, 443, 100, true, nil, liveAt))
	require.Len(t, r.activeTCPFlows, 2)
	require.Equal(t, 2, r.connections.Stats().Depth)
	r.expireIdle(received.Add(r.cfg.Connections.IdleTimeout + time.Second))
	require.Zero(t, domainStreamCount(r, clockdomain.Live))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Replay))
	require.Equal(t, 1, r.connections.Stats().Depth)
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	var liveCount int
	for _, event := range sink.events {
		if conn, ok := event.(events.ConnEvent); ok {
			liveCount++
			require.True(t, liveAt.Equal(conn.Envelope().Timestamp), "live idle expiry must not emit paused replay")
		}
	}
	sink.mu.Unlock()
	require.Equal(t, 1, liveCount)
	r.EOFDomain(clockdomain.Replay)
	require.Zero(t, r.connections.Stats().Depth)
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var replayUID, liveUID string
	for _, event := range sink.events {
		if conn, ok := event.(events.ConnEvent); ok {
			if conn.Envelope().Timestamp.Equal(replayAt) {
				replayUID = conn.Envelope().UID
			} else {
				liveUID = conn.Envelope().UID
			}
		}
	}
	require.NotEmpty(t, replayUID)
	require.NotEmpty(t, liveUID)
	require.NotEqual(t, replayUID, liveUID)
}

func TestClockDomainReplayEOFCompletesOnlyItsHTTPOwner(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	t.Cleanup(r.Close)
	replayAt := time.Unix(100, 0)
	liveAt := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	payload := []byte("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nclose body")
	for _, tc := range []struct {
		domain clockdomain.Domain
		at     time.Time
	}{{clockdomain.Replay, replayAt}, {clockdomain.Live, liveAt}} {
		observeDomainPacket(t, r, tc.domain, tcpPacket(t, 80, 42000, 100, true, nil, tc.at))
		observeDomainPacket(t, r, tc.domain, tcpPacket(t, 80, 42000, 101, false, payload, tc.at.Add(time.Second)))
	}
	require.Len(t, r.activeTCPFlows, 2)
	r.EOFDomain(clockdomain.Replay)
	require.Zero(t, domainStreamCount(r, clockdomain.Replay))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Live))
	require.Equal(t, 1, r.connections.Stats().Depth)
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	var httpCount int
	for _, event := range sink.events {
		if http, ok := event.(events.HTTPEvent); ok {
			httpCount++
			require.True(t, replayAt.Add(time.Second).Equal(http.Envelope().Timestamp))
			require.EqualValues(t, len("close body"), http.ResponseBodyLength)
		}
	}
	sink.mu.Unlock()
	require.Equal(t, 1, httpCount, "Replay EOF must not finalize Live close-delimited body")
	// Subsequent Replay progress/EOF must not advance or retire the paused Live
	// owner, and must not replay its own already completed callbacks.
	r.ExpireDomain(liveAt.Add(24*time.Hour), clockdomain.Replay)
	r.EOFDomain(clockdomain.Replay)
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Live))
	r.EOFDomain(clockdomain.Live)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	httpCount = 0
	for _, event := range sink.events {
		if _, ok := event.(events.HTTPEvent); ok {
			httpCount++
		}
	}
	require.Equal(t, 2, httpCount)
}

func TestClockDomainsShareOneTCPStreamAndByteAllowance(t *testing.T) {
	r, d, _ := testRuntime(t, 64)
	t.Cleanup(r.Close)
	r.cfg.MaxReassemblyStreams = 1
	replayAt := time.Unix(100, 0)
	observeDomainPacket(t, r, clockdomain.Replay, tcpPacket(t, 42000, 443, 100, true, nil, replayAt))
	used := r.ReassemblyRetentionStats().Used
	require.Positive(t, used)
	observeDomainPacket(t, r, clockdomain.Live, tcpPacket(t, 43000, 443, 100, true, nil, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Replay))
	require.Zero(t, domainStreamCount(r, clockdomain.Live))
	require.Equal(t, used, r.ReassemblyRetentionStats().Used)
	require.Positive(t, r.Stats().ReassemblyRejected)
	r.EOFDomain(clockdomain.Replay)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	// Both domains draw from this same existing ledger; reducing its remaining
	// bytes rejects Live rather than constructing a second per-domain owner.
	budget := r.reassemblyRetention
	held := budget.snapshot().Limit - 1
	require.True(t, budget.reserve(held, "workspace"))
	observeDomainPacket(t, r, clockdomain.Live, tcpPacket(t, 43000, 443, 200, true, nil, time.Unix(200, 0)))
	require.Empty(t, r.activeTCPFlows)
	require.Equal(t, held, budget.snapshot().Used)
	require.Positive(t, budget.snapshot().Rejected)
	budget.release(held)
	r.EOF()
	require.Zero(t, budget.snapshot().Used)
	require.NoError(t, d.Close(context.Background()))
}

func TestClockDomainDNSIdleExpiryAndEOFDoNotCrossDomains(t *testing.T) {
	r, _, _, proofs := dnsCorrelationRuntime(t, false)
	r.cfg.LiveExpiry = true
	received := time.Unix(1000, 0)
	r.cfg.Now = func() time.Time { return received }
	cfg := dnsparser.DefaultTunnelingConfig()
	cfg.DisableJanitor = true
	cfg.MaxAge = time.Minute
	cfg.ExpireAtDeadline = true
	if r.dnsTunneling != nil {
		r.dnsTunneling.Stop()
	}
	r.dnsTunneling = dnsparser.NewTunnelingDetector(cfg)
	query := func(domain clockdomain.Domain, at time.Time, response bool) {
		from, to, sport, dport := "192.0.2.1", "192.0.2.53", uint16(42000), uint16(18053)
		if response {
			from, to, sport, dport = to, from, dport, sport
		}
		info, err := eventfixture.NetworkDatagram(from, to, sport, dport, canonicalDNSPayload(t, 42, "query.test", response), at)
		require.NoError(t, err)
		observeDomainPacket(t, r, domain, info)
	}
	replayAt := time.Time{}
	liveAt := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	query(clockdomain.Replay, replayAt, false)
	query(clockdomain.Live, liveAt, false)
	require.Equal(t, 2, r.dnsQueries.Stats().Pending)
	require.Equal(t, 2, r.dnsTunneling.Stats().Domains)
	r.expireIdle(received.Add(time.Minute))
	require.Equal(t, 1, r.dnsQueries.Stats().Pending)
	require.Equal(t, 1, r.dnsTunneling.Stats().Domains)
	r.EOFDomain(clockdomain.Live)
	require.Equal(t, 1, r.dnsQueries.Stats().Pending)
	require.Equal(t, 1, r.dnsTunneling.Stats().Domains)
	query(clockdomain.Replay, replayAt.Add(time.Second), true)
	require.Len(t, *proofs, 3)
	require.True(t, (*proofs)[2].correlated)
	require.EqualValues(t, 1000, (*proofs)[2].millis)
	r.EOFDomain(clockdomain.Replay)
	require.Zero(t, r.dnsQueries.Stats().Entries)
	require.Zero(t, r.dnsTunneling.Stats().Domains)
}

func TestClockDomainRuntimeIdleInventoryKeepsCaptureOrdering(t *testing.T) {
	r, d, _ := inventoryRuntime(t)
	t.Cleanup(r.Close)
	r.cfg.Policy.Inventory.Retention = time.Minute
	require.NoError(t, r.Reset())
	r.cfg.LiveExpiry = true
	received := time.Unix(1000, 0)
	r.cfg.Now = func() time.Time { return received }
	liveAt := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	replayAt := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	scope := sha256.Sum256([]byte("idle-inventory-scope"))
	evidence := inventory.Evidence{Host: events.EvidenceUDPBidirectional}
	observation := func(at time.Time) events.ConnEvent {
		return events.NewConnEvent(events.Envelope{Timestamp: at, NodeID: "mixed-edge", Flow: events.FlowTuple{SourceAddress: netip.MustParseAddr("192.0.2.10"), DestinationAddress: netip.MustParseAddr("192.0.2.20"), SourcePort: 42000, DestinationPort: 123, Protocol: 17}})
	}
	require.Len(t, r.inventory.ObserveScopedDomain(clockdomain.Replay, scope, replayAt, observation(replayAt), evidence), 2)
	observeDomainPacket(t, r, clockdomain.Live, tcpPacket(t, 42000, 443, 100, true, nil, liveAt))
	// The actual runtime idle path must advance retention only. It must not
	// claim a captured packet at +2s arrived before a delayed physical +1s record.
	r.expireIdle(received.Add(2 * time.Second))
	require.Len(t, r.inventory.ObserveScopedDomain(clockdomain.Live, scope, liveAt.Add(time.Second), observation(liveAt.Add(time.Second)), evidence), 2)
	require.Zero(t, r.inventory.Stats().Late)
	require.Equal(t, 4, r.inventory.Stats().Entries)
	require.Empty(t, r.inventory.ObserveScopedDomain(clockdomain.Replay, scope, replayAt.Add(time.Second), observation(replayAt.Add(time.Second)), evidence), "Replay evidence remains retained and deduplicated")
	require.Zero(t, r.inventory.Stats().Late)
	r.expireIdle(received.Add(2 * time.Minute))
	require.Equal(t, 2, r.inventory.Stats().Entries, "Live idle retention still expires while Replay stays paused")
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
}
