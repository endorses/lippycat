package eventanalysis

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func dnsRetentionRuntime(t *testing.T, limit uint64, udpOnly bool, selector DNSMessageSelector) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("dns-retention")
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, dispatcher.Register(sink))
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	dns := policy.EffectiveDNS()
	dns.Ports = []uint16{18053}
	correlation := dnsparser.DefaultCorrelationConfig()
	dns.QueryCorrelation = &correlation
	policy.DNS = &dns
	runtime, err := New(Config{Dispatcher: dispatcher, Policy: &policy, DNS: &DNSConfig{MaxRetainedBytes: limit, UDPOnly: udpOnly, Selector: selector}})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(context.Background()))
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	return runtime, dispatcher, sink
}
func dnsRetentionLimit(t *testing.T) uint64 {
	t.Helper()
	decode, err := DNSDecodingReservation(canonicalDNSPayload(t, 7, "query.test", false))
	require.NoError(t, err)
	return decode + 4*fixedConnectionBytes() + 256<<10
}
func dnsRetentionPacket(t *testing.T, r *Runtime, source Source, seq uint32, flags string, payload []byte, at time.Time) {
	t.Helper()
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, flags, string(payload), at, 18053)))
	stats := r.DNSRetentionStats()
	require.LessOrEqual(t, stats.Used, stats.Limit)
	require.LessOrEqual(t, stats.Peak, stats.Limit)
}
func dnsRetentionCloseOne(t *testing.T, r *Runtime, stream *applicationStream) {
	t.Helper()
	r.mu.Lock()
	closed := r.tcpAssembler.CloseStream(stream.netFlow, stream.tcpFlow, stream.flowKey.namespace)
	r.mu.Unlock()
	require.True(t, closed)
}

func TestDNSRetentionRejectsTinyConfigurationsBeforeAllocation(t *testing.T) {
	for _, udpOnly := range []bool{false, true} {
		minimum := DNSMinimumDecodingReservation()
		if !udpOnly {
			minimum += fixedConnectionBytes()
		}
		require.Error(t, (&DNSConfig{UDPOnly: udpOnly, MaxRetainedBytes: minimum - 1}).Validate())
		require.NoError(t, (&DNSConfig{UDPOnly: udpOnly, MaxRetainedBytes: minimum}).Validate())
		require.NoError(t, (&DNSConfig{UDPOnly: udpOnly}).Validate(), "zero preserves internal legacy profile")
	}
}

func TestDNSRetentionAggregateScopesShareLimitAndReleaseEOF(t *testing.T) {
	limit := dnsRetentionLimit(t)
	r, _, _ := dnsRetentionRuntime(t, limit, false, nil)
	at := time.Unix(7000, 0)
	// Distinct source scopes with identical endpoints draw from one ledger.
	for i := 0; i < 128 && r.DNSRetentionStats().WorkspaceRejected == 0; i++ {
		dnsRetentionPacket(t, r, Source{NodeID: fmt.Sprintf("scope-%03d", i)}, 100, "S", nil, at)
	}
	require.GreaterOrEqual(t, len(r.activeTCPFlows), 2)
	require.Positive(t, r.DNSRetentionStats().WorkspaceRejected)
	require.True(t, r.dnsRequireSYN)
	require.Positive(t, r.DNSRetentionStats().Used)
	require.Zero(t, r.HTTPRetentionStats().Used)
	r.EOF()
	require.Zero(t, r.DNSRetentionStats().Used)
	require.Zero(t, r.Stats().DNSQueries.Entries)
	require.Equal(t, r.DNSRetentionStats(), r.Stats().DNSRetention)
}

func TestDNSRetentionDecoderReservationPrecedesSelectorAndSpansPublication(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	calls := 0
	refused, _, _ := dnsRetentionRuntime(t, reservation-1, true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { calls++; return true }))
	dnsCorrelationUDP(t, refused, Source{NodeID: "edge"}, 7, false, time.Unix(7100, 0), 41000, payload)
	require.Zero(t, calls)
	require.Positive(t, refused.DNSRetentionStats().DecodeRejected)
	require.Zero(t, refused.DNSRetentionStats().Used)
	var admitted *Runtime
	admitted, d, s := dnsRetentionRuntime(t, reservation, true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool {
		calls++
		require.Equal(t, reservation, admitted.DNSRetentionStats().Used, "decoded metadata remains charged through selector")
		return true
	}))
	dnsCorrelationUDP(t, admitted, Source{NodeID: "edge"}, 7, false, time.Unix(7100, 0), 41000, payload)
	require.Equal(t, 1, calls)
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 1)
	require.Zero(t, admitted.DNSRetentionStats().Used, "dispatcher custody is independent after synchronous publication")
	require.Equal(t, reservation, admitted.DNSRetentionStats().Peak)
}

func TestDNSRetentionQueuedPagesChargeContextBeforeCopy(t *testing.T) {
	r, d, s := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
	at := time.Unix(7200, 0)
	source := Source{NodeID: "queued", ProcessorNodeIDs: []string{"original-relay"}}
	frame := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
	dnsRetentionPacket(t, r, source, 100, "S", nil, at)
	before := r.DNSRetentionStats().Used
	dnsRetentionPacket(t, r, source, 104, "A", frame[3:], at.Add(time.Millisecond))
	require.Greater(t, r.DNSRetentionStats().Used-before, uint64(reassembly.PageRetentionBytes(1)), "queued page context ownership is charged in addition to page storage")
	source.ProcessorNodeIDs[0] = "changed-relay"
	dnsRetentionPacket(t, r, source, 101, "A", frame[:3], at.Add(2*time.Millisecond))
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 1)
	require.Equal(t, []string{"original-relay"}, got[0].Envelope().Provenance.ProcessorNodeIDs)
	r.EOF()
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSRetentionPageRefusalFencesBeforeCopyAndReleasesTerminal(t *testing.T) {
	r, d, s := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
	source := Source{NodeID: "page-refusal"}
	at := time.Unix(7300, 0)
	dnsRetentionPacket(t, r, source, 100, "S", nil, at)
	before := r.DNSRetentionStats()
	temporary := sourceContextReservation(source, "") + uint64(len(events.CaptureScopeFull))
	held := before.Limit - before.Used - temporary - uint64(reassembly.PageRetentionBytes(1))/2
	require.True(t, r.dnsRetention.reserve(held, "workspace"))
	frame := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
	dnsRetentionPacket(t, r, source, 104, "A", frame[3:], at)
	require.EqualValues(t, 1, r.DNSRetentionStats().PagesRejected)
	for _, stream := range r.activeTCPFlows {
		require.True(t, stream.integrityFailed)
		require.Empty(t, stream.buffer)
	}
	r.dnsRetention.release(held)
	dnsRetentionPacket(t, r, source, 101, "A", frame, at)
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Empty(t, got)
	r.EOF()
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSRetentionWorkspaceRefusalPreservesOwnerRequiresFreshSYN(t *testing.T) {
	r, d, s := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
	at := time.Unix(7400, 0)
	first := Source{NodeID: "owner"}
	refused := Source{NodeID: "refused"}
	frame := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
	dnsRetentionPacket(t, r, first, 100, "S", nil, at)
	dnsRetentionPacket(t, r, first, 101, "A", frame[:1], at)
	temporary := sourceContextReservation(refused, "") + uint64(len(events.CaptureScopeFull))
	stats := r.DNSRetentionStats()
	held := stats.Limit - stats.Used - temporary - fixedConnectionBytes()/2
	require.True(t, r.dnsRetention.reserve(held, "workspace"))
	dnsRetentionPacket(t, r, refused, 101, "A", frame[:1], at)
	require.Positive(t, r.DNSRetentionStats().WorkspaceRejected)
	require.True(t, r.dnsRequireSYN)
	r.dnsRetention.release(held)
	dnsRetentionPacket(t, r, first, 102, "A", frame[1:], at.Add(time.Millisecond))
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 1, "existing admitted owner survives refusal of another flow")
	dnsRetentionPacket(t, r, refused, 102, "A", frame, at.Add(2*time.Millisecond))
	require.Len(t, r.activeTCPFlows, 1, "free capacity cannot rearm refused midstream bytes")
	dnsRetentionPacket(t, r, refused, 300, "S", nil, at.Add(3*time.Millisecond))
	dnsRetentionPacket(t, r, refused, 301, "A", frame, at.Add(4*time.Millisecond))
	got, _ = dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 2)
	r.EOF()
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSRetentionTerminalPathsReleaseIncompleteOwnership(t *testing.T) {
	for _, boundary := range []string{"eof", "reset", "close", "expiry", "overlap", "gap"} {
		t.Run(boundary, func(t *testing.T) {
			r, _, _ := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
			source := Source{NodeID: "terminal"}
			at := time.Unix(7500, 0)
			frame := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
			dnsRetentionPacket(t, r, source, 100, "S", nil, at)
			dnsRetentionPacket(t, r, source, 101, "A", frame[:8], at)
			require.Positive(t, r.DNSRetentionStats().Used)
			switch boundary {
			case "eof":
				r.EOF()
			case "reset":
				require.NoError(t, r.Reset())
			case "close":
				r.Close()
			case "expiry":
				r.Expire(at.Add(6 * time.Minute))
			case "overlap":
				conflicting := append([]byte(nil), frame[:8]...)
				conflicting[4] ^= 1
				dnsRetentionPacket(t, r, source, 101, "A", conflicting, at)
				for _, stream := range r.activeTCPFlows {
					require.True(t, stream.integrityFailed)
					require.Empty(t, stream.buffer)
					dnsRetentionCloseOne(t, r, stream)
				}
			case "gap":
				dnsRetentionPacket(t, r, source, 110, "A", frame[9:], at)
				r.Expire(at.Add(6 * time.Minute))
			}
			require.Zero(t, r.DNSRetentionStats().Used)
			require.LessOrEqual(t, r.DNSRetentionStats().Peak, r.DNSRetentionStats().Limit)
		})
	}
}

func TestDNSRetentionCoalescedMessagesReleaseDecodeAndClearConsumedReferences(t *testing.T) {
	r, d, s := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
	source := Source{NodeID: "coalesced"}
	at := time.Unix(7600, 0)
	dnsRetentionPacket(t, r, source, 100, "S", nil, at)
	sequence := uint32(101)
	var retained uint64
	for i := 0; i < 5; i++ {
		first := canonicalDNSFrame(canonicalDNSPayload(t, 7, fmt.Sprintf("first%d.test", i), false))
		second := canonicalDNSFrame(canonicalDNSPayload(t, 8, fmt.Sprintf("other%d.test", i), false))
		frames := append(first, second...)
		dnsRetentionPacket(t, r, source, sequence, "A", frames, at.Add(time.Duration(i)*time.Millisecond))
		sequence += uint32(len(frames))
		got, _ := dnsReassemblyOutput(t, d, s)
		require.Len(t, got, 2*(i+1))
		for previous := 0; previous <= i; previous++ {
			require.Equal(t, fmt.Sprintf("first%d.test", previous), got[2*previous].Query)
			require.Equal(t, fmt.Sprintf("other%d.test", previous), got[2*previous+1].Query)
		}
		for _, stream := range r.activeTCPFlows {
			require.Empty(t, stream.buffer)
			for _, mark := range stream.marks[:cap(stream.marks)] {
				require.Equal(t, reassemblyMark{}, mark)
			}
		}
		if i == 0 {
			retained = r.DNSRetentionStats().Used
		} else {
			require.Equal(t, retained, r.DNSRetentionStats().Used, "consumed capacity reused without losing its charge")
		}
	}
	r.EOF()
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSRetentionDecodeRefusalTaintsOldRequestWithoutFabricatedAssociation(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	var correlated []bool
	r, _, _ := dnsRetentionRuntime(t, 2*reservation, true, DNSMessageSelectorFunc(func(in DNSMessageSelectionInput) bool {
		correlated = append(correlated, in.Metadata.CorrelatedQuery)
		return true
	}))
	at := time.Unix(7700, 0)
	source := Source{NodeID: "edge"}
	dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
	held := r.DNSRetentionStats().Limit - reservation + 1
	require.True(t, r.dnsRetention.reserve(held, "workspace"))
	dnsCorrelationUDP(t, r, source, 7, false, at.Add(time.Millisecond), 41000, nil)
	require.Len(t, correlated, 1, "refused decoder does not invoke selector")
	require.Positive(t, r.DNSRetentionStats().DecodeRejected)
	r.dnsRetention.release(held)
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(2*time.Millisecond), 41000, nil)
	require.Equal(t, []bool{false, false}, correlated, "refused complete query cannot leave old unique ownership reusable")
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSRetentionOutsideConfiguredPortsCannotAllocateFraming(t *testing.T) {
	r, _, _ := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
	packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 41000, 53, canonicalDNSPayload(t, 7, "query.test", false), time.Unix(7800, 0))
	require.NoError(t, err)
	require.NoError(t, r.ObservePacket(Source{NodeID: "outside"}, packet))
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.DNSRetentionStats().Used)
	require.Zero(t, r.DNSRetentionStats().Peak)
	// A TCP hint cannot widen the dedicated port allowlist either.
	require.NoError(t, r.ObservePacket(Source{NodeID: "outside"}, tcpPacket(t, 41000, 53, 100, true, []byte{0}, time.Unix(7800, 0))))
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.DNSRetentionStats().Used)
}

func TestDNSRetentionBufferAndSourceRefusalReleaseTerminalOwnership(t *testing.T) {
	for _, kind := range []string{"buffer", "metadata"} {
		t.Run(kind, func(t *testing.T) {
			r, d, s := dnsRetentionRuntime(t, dnsRetentionLimit(t), false, nil)
			source := Source{NodeID: "owner"}
			at := time.Unix(7900, 0)
			frame := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
			dnsRetentionPacket(t, r, source, 100, "S", nil, at)
			dnsRetentionPacket(t, r, source, 101, "A", frame[:1], at)
			if kind == "buffer" {
				stats := r.DNSRetentionStats()
				temporary := sourceContextReservation(source, "") + uint64(len(events.CaptureScopeFull))
				held := stats.Limit - stats.Used - temporary - uint64(len(frame)-1)/2
				require.True(t, r.dnsRetention.reserve(held, "workspace"))
				dnsRetentionPacket(t, r, source, 102, "A", frame[1:], at)
				require.Positive(t, r.DNSRetentionStats().BufferRejected)
				r.dnsRetention.release(held)
			} else {
				hostile := Source{NodeID: "oversized-context", ProcessorNodeIDs: []string{strings.Repeat("x", 1<<20)}}
				dnsRetentionPacket(t, r, hostile, 100, "S", nil, at)
				require.Positive(t, r.DNSRetentionStats().MetadataRejected)
			}
			for _, stream := range r.activeTCPFlows {
				require.True(t, stream.integrityFailed)
				require.Empty(t, stream.buffer)
			}
			got, _ := dnsReassemblyOutput(t, d, s)
			require.Empty(t, got)
			r.EOF()
			require.Zero(t, r.DNSRetentionStats().Used)
		})
	}
}
