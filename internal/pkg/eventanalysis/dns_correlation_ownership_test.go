package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestDNSCorrelationMetadataOnlyDoesNotMutateBorrowedInputOrAssertAssociation(t *testing.T) {
	for _, dedicated := range []bool{false, true} {
		t.Run(map[bool]string{false: "generic explicit correlation", true: "dedicated profile"}[dedicated], func(t *testing.T) {
			producer, err := events.NewLiveProducer("metadata-ownership")
			require.NoError(t, err)
			dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 32, SinkQueueSize: 32, Producer: producer})
			require.NoError(t, err)
			sink := &memorySink{}
			require.NoError(t, dispatcher.Register(sink))
			policy := eventconfig.Default()
			dnsPolicy := policy.EffectiveDNS()
			correlation := dnsparser.CorrelationConfig{MaxPending: 16, MaxBytes: 1 << 20, MaxAge: time.Second}
			dnsPolicy.QueryCorrelation = &correlation
			dnsPolicy.DetectTunneling = false
			policy.DNS = &dnsPolicy
			cfg := Config{Dispatcher: dispatcher, Policy: &policy}
			selectorCalls := 0
			if dedicated {
				cfg.DNS = &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { selectorCalls++; return true })}
			}
			runtime, err := New(cfg)
			require.NoError(t, err)
			require.NoError(t, dispatcher.Start(context.Background()))
			t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
			raw := &data.CapturedPacket{TimestampNs: time.Unix(1000, 0).UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.53", DstIp: "192.0.2.1", SrcPort: 53, DstPort: 41000, Transport: "udp", Protocol: "DNS", Dns: &data.DNSMetadata{TransactionId: 7, IsResponse: true, QueryName: "borrowed.test", QueryType: "A", CorrelatedQuery: true, QueryResponseTimeMs: 1234, Answers: []*data.DNSAnswer{{Name: "borrowed.test", Data: "192.0.2.20"}}}}}
			before := proto.Clone(raw)
			require.NoError(t, runtime.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{raw}))
			require.True(t, proto.Equal(before, raw), "clearing untrusted correlation must not rewrite a caller-owned capture")
			require.NoError(t, dispatcher.Flush(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			dnsEvents := 0
			for _, event := range sink.events {
				if dns, ok := event.(events.DNSEvent); ok {
					dnsEvents++
					require.Zero(t, dns.RTT, "transported association flags are not captured question proof")
				}
			}
			if dedicated {
				require.Zero(t, dnsEvents)
				require.Zero(t, selectorCalls)
			} else {
				require.Equal(t, 1, dnsEvents, "generic metadata compatibility remains available without invented association")
			}
			require.Zero(t, runtime.Stats().DNSQueries.Entries, "metadata-only input cannot seed association state")
		})
	}
}

func TestDNSCorrelationMissingUDPCaptureTimestampCannotSupplyRTT(t *testing.T) {
	for _, missingQuery := range []bool{true, false} {
		t.Run(map[bool]string{true: "query timestamp", false: "response timestamp"}[missingQuery], func(t *testing.T) {
			r, d, s, proofs := dnsCorrelationRuntime(t, false)
			source := Source{NodeID: "edge", CaptureEpoch: "timestamp-proof"}
			at := time.Unix(1000, 0)
			r.cfg.Now = func() time.Time { return at }
			queryTime, responseTime := at, at.Add(time.Millisecond)
			if missingQuery {
				queryTime = time.Time{}
			} else {
				responseTime = time.Time{}
			}
			dnsCorrelationUDP(t, r, source, 7, false, queryTime, 41000, nil)
			if missingQuery {
				require.Zero(t, r.Stats().DNSQueries.Pending, "a fallback envelope timestamp is not captured query time")
			}
			dnsCorrelationUDP(t, r, source, 7, true, responseTime, 41000, nil)
			require.Len(t, *proofs, 2)
			require.False(t, (*proofs)[1].correlated)
			require.Zero(t, (*proofs)[1].millis)
			require.Zero(t, r.Stats().DNSQueries.Correlated)
			// An unclocked query may quarantine fresh association admissions.
			// After the trusted capture clock advances beyond the helper's
			// ten-second age bound, a known barrier still frames and associates.
			dnsCorrelationUDP(t, r, source, 8, false, at.Add(11*time.Second), 41000, nil)
			dnsCorrelationUDP(t, r, source, 8, true, at.Add(11*time.Second+5*time.Millisecond), 41000, nil)
			require.Len(t, *proofs, 4)
			require.True(t, (*proofs)[3].correlated)
			require.EqualValues(t, 5, (*proofs)[3].millis)
			got, _ := dnsReassemblyOutput(t, d, s)
			require.Len(t, got, 4)
			require.Zero(t, got[1].RTT)
			require.Equal(t, 5*time.Millisecond, got[3].RTT)
		})
	}
}

func TestDNSCorrelationSplitTCPTimestampProofIncludesEveryFragment(t *testing.T) {
	for _, missingQuery := range []bool{true, false} {
		for _, missingFirst := range []bool{true, false} {
			name := map[bool]string{true: "query", false: "response"}[missingQuery] + map[bool]string{true: " first unknown", false: " last unknown"}[missingFirst]
			t.Run(name, func(t *testing.T) {
				r, d, s, proofs := dnsCorrelationRuntime(t, false)
				source := Source{NodeID: "edge", CaptureEpoch: "timestamp-proof"}
				at := time.Unix(1000, 0)
				fallback := at
				r.cfg.Now = func() time.Time { return fallback }
				query := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
				response := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", true))
				dnsCorrelationTCP(t, r, source, true, 100, true, nil, at)
				split := func(client bool, seq uint32, frame []byte, knownTime time.Time) {
					fallback = knownTime
					first, last := knownTime, knownTime
					if missingFirst {
						first = time.Time{}
					} else {
						last = time.Time{}
					}
					// Both resulting envelope timestamps are deliberately equal. Mark
					// coalescing must still preserve their different capture-time authority.
					dnsCorrelationTCP(t, r, source, client, seq, false, frame[:1], first)
					dnsCorrelationTCP(t, r, source, client, seq+1, false, frame[1:], last)
				}
				if missingQuery {
					split(true, 101, query, at)
					require.Zero(t, r.Stats().DNSQueries.Pending, "an unknown contributing byte cannot seed a timed request")
					dnsCorrelationTCP(t, r, source, false, 200, false, response, at.Add(5*time.Millisecond))
				} else {
					dnsCorrelationTCP(t, r, source, true, 101, false, query, at)
					require.Equal(t, 1, r.Stats().DNSQueries.Pending)
					split(false, 200, response, at.Add(5*time.Millisecond))
				}
				require.Len(t, *proofs, 2)
				require.False(t, (*proofs)[1].correlated)
				require.Zero(t, (*proofs)[1].millis)
				barrierQuery := canonicalDNSFrame(canonicalDNSPayload(t, 8, "query.test", false))
				barrierResponse := canonicalDNSFrame(canonicalDNSPayload(t, 8, "query.test", true))
				dnsCorrelationTCP(t, r, source, true, 101+uint32(len(query)), false, barrierQuery, at.Add(11*time.Second))
				dnsCorrelationTCP(t, r, source, false, 200+uint32(len(response)), false, barrierResponse, at.Add(11*time.Second+5*time.Millisecond))
				require.Len(t, *proofs, 4)
				require.True(t, (*proofs)[3].correlated)
				require.EqualValues(t, 5, (*proofs)[3].millis)
				got, _ := dnsReassemblyOutput(t, d, s)
				require.Len(t, got, 4)
				require.Zero(t, got[1].RTT)
				require.Equal(t, 5*time.Millisecond, got[3].RTT)
			})
		}
	}
}

func TestDNSCorrelationUnclockedReuseTaintsOnlyItsExistingKey(t *testing.T) {
	r, d, s, proofs := dnsCorrelationRuntime(t, false)
	source := Source{NodeID: "edge", CaptureEpoch: "unclocked-reuse"}
	at := time.Unix(1000, 0)
	r.cfg.Now = func() time.Time { return at.Add(24 * time.Hour) }
	dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
	dnsCorrelationUDP(t, r, source, 9, false, at.Add(time.Millisecond), 41000, nil)
	require.Equal(t, 2, r.Stats().DNSQueries.Pending)
	// The real wire identity is available, but its absent capture time cannot
	// supply ordering or advance expiry using the envelope's far-future fallback.
	dnsCorrelationUDP(t, r, source, 7, false, time.Time{}, 41000, nil)
	require.Equal(t, 1, r.Stats().DNSQueries.Pending, "reuse taints only ID7; fallback time cannot expire the distinct known ID9")
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(2*time.Millisecond), 41000, nil)
	dnsCorrelationUDP(t, r, source, 9, true, at.Add(3*time.Millisecond), 41000, nil)
	require.Len(t, *proofs, 5)
	require.False(t, (*proofs)[3].correlated, "unknown-time same-ID reuse must not silently borrow the earlier request")
	require.True(t, (*proofs)[4].correlated, "an already admitted unrelated owner retains its known capture clock")
	require.EqualValues(t, 2, (*proofs)[4].millis)
	dnsCorrelationUDP(t, r, source, 8, false, at.Add(11*time.Second), 41000, nil)
	dnsCorrelationUDP(t, r, source, 8, true, at.Add(11*time.Second+5*time.Millisecond), 41000, nil)
	require.Len(t, *proofs, 7)
	require.True(t, (*proofs)[6].correlated)
	require.EqualValues(t, 5, (*proofs)[6].millis)
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 7)
	require.Zero(t, got[3].RTT)
	require.Equal(t, 2*time.Millisecond, got[4].RTT)
	require.Equal(t, 5*time.Millisecond, got[6].RTT)
}

func TestDNSCorrelationUnclockedNewQueryCannotExpireDistinctKnownOwner(t *testing.T) {
	r, _, _, proofs := dnsCorrelationRuntime(t, false)
	source := Source{NodeID: "edge", CaptureEpoch: "unclocked-expiry"}
	at := time.Unix(1000, 0)
	r.cfg.Now = func() time.Time { return at.Add(24 * time.Hour) }
	dnsCorrelationUDP(t, r, source, 9, false, at, 41000, nil)
	dnsCorrelationUDP(t, r, source, 7, false, time.Time{}, 41000, nil)
	require.Equal(t, 1, r.Stats().DNSQueries.Pending, "unclocked new-ID quarantine leaves existing known requests intact")
	dnsCorrelationUDP(t, r, source, 9, true, at.Add(5*time.Millisecond), 41000, nil)
	require.Len(t, *proofs, 3)
	require.True(t, (*proofs)[2].correlated)
	require.EqualValues(t, 5, (*proofs)[2].millis)
	require.Equal(t, uint64(0), r.Stats().DNSQueries.Expired, "envelope fallback is not a DNS capture watermark")
}
