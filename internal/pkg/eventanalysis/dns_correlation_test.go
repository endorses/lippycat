package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type dnsCorrelationProof struct {
	response, correlated bool
	millis               int64
}

func dnsCorrelationRuntime(t *testing.T, selectResponses bool) (*Runtime, *events.Dispatcher, *memorySink, *[]dnsCorrelationProof) {
	t.Helper()
	producer, err := events.NewLiveProducer("dns-correlation")
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, dispatcher.Register(sink))
	policy := eventconfig.Default()
	dns := policy.EffectiveDNS()
	dns.Ports = []uint16{18053}
	cfg := dnsparser.CorrelationConfig{MaxPending: 16, MaxBytes: 1 << 20, MaxAge: 10 * time.Second}
	dns.QueryCorrelation = &cfg
	policy.DNS = &dns
	proofs := new([]dnsCorrelationProof)
	runtime, err := New(Config{Dispatcher: dispatcher, Policy: &policy, DNS: &DNSConfig{Selector: DNSMessageSelectorFunc(func(in DNSMessageSelectionInput) bool {
		*proofs = append(*proofs, dnsCorrelationProof{in.Metadata.IsResponse, in.Metadata.CorrelatedQuery, in.Metadata.QueryResponseTimeMs})
		return !selectResponses || in.Metadata.IsResponse
	})}})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(context.Background()))
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	return runtime, dispatcher, sink, proofs
}
func dnsCorrelationUDP(t *testing.T, r *Runtime, source Source, id uint16, response bool, at time.Time, clientPort uint16, payload []byte) {
	t.Helper()
	if payload == nil {
		payload = canonicalDNSPayload(t, id, "query.test", response)
	}
	from, to, sport, dport := "192.0.2.1", "192.0.2.53", clientPort, uint16(18053)
	if response {
		from, to, sport, dport = to, from, dport, sport
	}
	packet, err := eventfixture.NetworkDatagram(from, to, sport, dport, payload, at)
	require.NoError(t, err)
	require.NoError(t, r.ObservePacket(source, packet))
}
func dnsCorrelationTCP(t *testing.T, r *Runtime, source Source, client bool, sequence uint32, syn bool, payload []byte, at time.Time) {
	t.Helper()
	tcp := layers.TCP{SrcPort: 41000, DstPort: 18053, Seq: sequence, SYN: syn, ACK: !syn}
	if !client {
		tcp.SrcPort, tcp.DstPort = 18053, 41000
	}
	packet, err := eventfixture.SSHSegment(client, tcp, payload, at)
	require.NoError(t, err)
	require.NoError(t, r.ObservePacket(source, packet))
}

func TestDNSCorrelationRuntimeTracksBeforeOutputSelection(t *testing.T) {
	r, d, s, proofs := dnsCorrelationRuntime(t, true)
	source := Source{NodeID: "edge", CaptureEpoch: "epoch"}
	at := time.Unix(100, 0)
	dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(25*time.Millisecond), 41000, nil)
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 1, "rejected query still seeds correlation")
	require.True(t, got[0].IsResponse)
	require.Equal(t, 25*time.Millisecond, got[0].RTT)
	require.Equal(t, []dnsCorrelationProof{{false, false, 0}, {true, true, 25}}, *proofs)
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(30*time.Millisecond), 41000, nil)
	require.False(t, (*proofs)[2].correlated, "late duplicate is not another association")
}

func TestDNSCorrelationRuntimeSeparatesPortsAndSuppliedScopes(t *testing.T) {
	base, variants := associationScopeVariants(t)
	for name, scope := range variants {
		t.Run(name, func(t *testing.T) {
			r, _, _, proofs := dnsCorrelationRuntime(t, false)
			at := time.Unix(100, 0)
			source := Source{NodeID: "edge", CaptureEpoch: "epoch", ObservationScope: base}
			dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
			other := source
			other.ObservationScope = scope
			dnsCorrelationUDP(t, r, other, 7, true, at.Add(time.Millisecond), 41000, nil)
			require.False(t, (*proofs)[1].correlated)
			dnsCorrelationUDP(t, r, source, 7, true, at.Add(2*time.Millisecond), 41001, nil)
			require.False(t, (*proofs)[2].correlated)
			dnsCorrelationUDP(t, r, source, 7, true, at.Add(3*time.Millisecond), 41000, nil)
			require.True(t, (*proofs)[3].correlated)
		})
	}
}

func TestDNSCorrelationRuntimeObservationClockAndIdleExpiry(t *testing.T) {
	for _, idle := range []bool{false, true} {
		t.Run(map[bool]string{false: "explicit", true: "live idle"}[idle], func(t *testing.T) {
			r, _, _, proofs := dnsCorrelationRuntime(t, false)
			at := time.Unix(100, 0)
			local := time.Unix(900000, 0)
			r.cfg.LiveExpiry = idle
			r.cfg.Now = func() time.Time { return local }
			source := Source{NodeID: "edge"}
			dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
			dnsCorrelationUDP(t, r, source, 7, true, at.Add(-time.Millisecond), 41000, nil)
			require.False(t, (*proofs)[1].correlated, "backward response cannot create negative RTT")
			if idle {
				r.expireIdle(local.Add(10 * time.Second))
				r.expireIdle(local.Add(time.Second))
			} else {
				r.Expire(at.Add(10 * time.Second))
				r.Expire(at)
			}
			require.Zero(t, r.Stats().DNSQueries.Entries, "expiry is inclusive and cannot regress")
			dnsCorrelationUDP(t, r, source, 7, true, at.Add(9*time.Second), 41000, nil)
			require.False(t, (*proofs)[2].correlated, "backward timestamps cannot resurrect expired request")
		})
	}
}

func TestDNSCorrelationRuntimeAllQuestionIdentityAndMismatch(t *testing.T) {
	wire := func(response bool, second string) []byte {
		message := &layers.DNS{ID: 7, QR: response, Questions: []layers.DNSQuestion{{Name: []byte("first.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}, {Name: []byte(second), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN}}}
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, message))
		return buffer.Bytes()
	}
	r, _, _, proofs := dnsCorrelationRuntime(t, false)
	source := Source{NodeID: "edge"}
	at := time.Unix(100, 0)
	dnsCorrelationUDP(t, r, source, 7, false, at, 41000, wire(false, "second.test"))
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(time.Millisecond), 41000, wire(true, "other.test"))
	require.False(t, (*proofs)[1].correlated, "matching first question alone is insufficient")
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(2*time.Millisecond), 41000, wire(true, "second.test"))
	require.False(t, (*proofs)[2].correlated, "contradictory response taints pending ID")
	r.EOF()
	dnsCorrelationUDP(t, r, source, 7, false, at.Add(time.Second), 41000, wire(false, "second.test"))
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(time.Second+time.Millisecond), 41000, wire(true, "SECOND.test"))
	require.True(t, (*proofs)[4].correlated, "all-question wire identity folds DNS ASCII case")
}

func TestDNSCorrelationRuntimeSplitTCPAndGenerationReplacement(t *testing.T) {
	r, d, s, proofs := dnsCorrelationRuntime(t, false)
	source := Source{NodeID: "edge", CaptureEpoch: "epoch"}
	at := time.Unix(100, 0)
	query := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
	response := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", true))
	dnsCorrelationTCP(t, r, source, true, 100, true, nil, at)
	dnsCorrelationTCP(t, r, source, true, 101, false, query[:1], at)
	dnsCorrelationTCP(t, r, source, true, 102, false, query[1:], at.Add(time.Millisecond))
	dnsCorrelationTCP(t, r, source, false, 200, false, response[:9], at.Add(20*time.Millisecond))
	dnsCorrelationTCP(t, r, source, false, 209, false, response[9:], at.Add(26*time.Millisecond))
	require.Len(t, *proofs, 2)
	require.True(t, (*proofs)[1].correlated, "both directions share one native connection generation")
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Equal(t, 25*time.Millisecond, got[1].RTT, "final byte capture timestamps drive RTT")
	// A fresh native SYN retires outstanding ownership for the old generation.
	next := canonicalDNSFrame(canonicalDNSPayload(t, 8, "query.test", false))
	dnsCorrelationTCP(t, r, source, true, 101+uint32(len(query)), false, next, at.Add(time.Second))
	require.Equal(t, 1, r.Stats().DNSQueries.Pending)
	dnsCorrelationTCP(t, r, source, true, 10000, true, nil, at.Add(2*time.Second))
	newResponse := canonicalDNSFrame(canonicalDNSPayload(t, 8, "query.test", true))
	dnsCorrelationTCP(t, r, source, false, 20000, false, newResponse, at.Add(3*time.Second))
	require.Len(t, *proofs, 4, "new generation response must complete before checking association")
	require.False(t, (*proofs)[3].correlated, "new stream generation cannot inherit old request")
}

func TestDNSCorrelationRuntimeNativeGapRetiresRequestAndResetClears(t *testing.T) {
	r, _, _, proofs := dnsCorrelationRuntime(t, false)
	// A single queued native page forces an observable positive sequence gap.
	r.tcpAssembler = capture.NewTCPAssemblerWithLimits(&applicationFactory{runtime: r}, 1, 1)
	source := Source{NodeID: "edge"}
	at := time.Unix(100, 0)
	query := canonicalDNSFrame(canonicalDNSPayload(t, 7, "query.test", false))
	dnsCorrelationTCP(t, r, source, true, 100, true, nil, at)
	dnsCorrelationTCP(t, r, source, true, 101, false, query, at)
	require.Equal(t, 1, r.Stats().DNSQueries.Pending)
	dnsCorrelationTCP(t, r, source, true, 101+uint32(len(query))+10, false, query, at.Add(time.Millisecond))
	require.Zero(t, r.Stats().DNSQueries.Entries, "native gap invalidates request ownership before stream close")
	require.Len(t, *proofs, 1, "gap payload cannot rearm framing")
	require.NoError(t, r.Reset())
	dnsCorrelationUDP(t, r, source, 8, false, at.Add(time.Second), 41000, nil)
	require.Equal(t, 1, r.Stats().DNSQueries.Pending)
	r.EOF()
	require.Zero(t, r.Stats().DNSQueries.Entries)
}

func TestDNSCorrelationRuntimeUntrustedMetadataCannotAssociate(t *testing.T) {
	r, _, _, proofs := dnsCorrelationRuntime(t, false)
	source := Source{NodeID: "edge"}
	at := time.Unix(100, 0)
	dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
	packet, err := eventfixture.NetworkDatagram("192.0.2.53", "192.0.2.1", 18053, 41000, []byte{0, 1, 2}, at.Add(time.Millisecond))
	require.NoError(t, err)
	raw := dnsReassemblyCaptured(packet, "DNS")
	raw.Metadata.Dns = &data.DNSMetadata{TransactionId: 7, IsResponse: true, QueryName: "query.test", CorrelatedQuery: true, QueryResponseTimeMs: 999}
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
	require.Len(t, *proofs, 1, "malformed wire and transported metadata do not create completed evidence")
	packet, err = eventfixture.NetworkDatagram("192.0.2.53", "192.0.2.1", 18053, 41000, canonicalDNSPayload(t, 8, "query.test", true), at.Add(2*time.Millisecond))
	require.NoError(t, err)
	raw = dnsReassemblyCaptured(packet, "DNS")
	raw.Metadata.Dns = &data.DNSMetadata{TransactionId: 7, IsResponse: true, QueryName: "query.test", CorrelatedQuery: true, QueryResponseTimeMs: 999}
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
	require.False(t, (*proofs)[1].correlated, "wire ID overrides forged positive association metadata")
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(3*time.Millisecond), 41000, nil)
	require.True(t, (*proofs)[2].correlated, "invalid input cannot consume valid pending owner")
}

func TestDNSCorrelationRuntimeQuestionlessResponseStillEmitsUnassociated(t *testing.T) {
	r, d, s, proofs := dnsCorrelationRuntime(t, false)
	source := Source{NodeID: "edge"}
	at := time.Unix(100, 0)
	dnsCorrelationUDP(t, r, source, 7, false, at, 41000, nil)
	message := &layers.DNS{ID: 7, QR: true}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, message))
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(time.Millisecond), 41000, buffer.Bytes())
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Len(t, got, 2, "missing question evidence affects association, not valid wire emission")
	require.False(t, (*proofs)[1].correlated)
	require.Zero(t, got[1].RTT)
	dnsCorrelationUDP(t, r, source, 7, true, at.Add(2*time.Millisecond), 41000, nil)
	require.True(t, (*proofs)[2].correlated)
}
