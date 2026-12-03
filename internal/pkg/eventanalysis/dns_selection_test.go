package eventanalysis

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func dnsSelectedRuntime(t *testing.T, ports []uint16, cfg *DNSConfig) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, e := events.NewLiveProducer("selected-dns")
	require.NoError(t, e)
	d, e := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, e)
	sink := &memorySink{}
	require.NoError(t, d.Register(sink))
	policy := eventconfig.Default()
	dns := eventconfig.DefaultDNS()
	dns.Ports = ports
	dns.DetectTunneling = true
	dns.Threshold = 0
	dns.Debounce = 0
	policy.DNS = &dns
	r, e := New(Config{Dispatcher: d, Policy: &policy, DNS: cfg})
	require.NoError(t, e)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	return r, d, sink
}
func TestDNSSelectionValidatedUDPAndNoticesShareGate(t *testing.T) {
	for _, accept := range []bool{true, false} {
		t.Run(map[bool]string{true: "accept", false: "reject"}[accept], func(t *testing.T) {
			calls := 0
			r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(in DNSMessageSelectionInput) bool {
				calls++
				require.Equal(t, "udp", in.Transport)
				require.EqualValues(t, 41000, in.SourcePort)
				require.EqualValues(t, 18053, in.DestinationPort)
				require.Equal(t, "192.0.2.1", in.Source.String())
				require.Equal(t, []string{"query.example.test"}, in.Domains)
				return accept
			})})
			payload := canonicalDNSPayload(t, 17, "query.example.test", false)
			packet, e := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, 18053, payload, time.Unix(100, 0))
			require.NoError(t, e)
			require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
			got, notices := dnsReassemblyOutput(t, d, s)
			require.Equal(t, 1, calls)
			if accept {
				require.Len(t, got, 1)
				require.Len(t, notices, 1)
			} else {
				require.Empty(t, got)
				require.Empty(t, notices)
				require.Zero(t, r.Stats().DNS.Domains)
			}
		})
	}
}
func TestDNSSelectionAllQuestionsAnswerOwnersAndCNAMETargets(t *testing.T) {
	wire := &layers.DNS{ID: 9, QR: true, Questions: []layers.DNSQuestion{{Name: []byte("first.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}, {Name: []byte("second.test"), Type: layers.DNSTypeAAAA, Class: layers.DNSClassIN}}, Answers: []layers.DNSResourceRecord{{Name: []byte("answer.test"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, TTL: 20, CNAME: []byte("target.test")}}}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, wire))
	calls := 0
	r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(in DNSMessageSelectionInput) bool {
		calls++
		require.Equal(t, "first.test", in.Metadata.QueryName)
		require.Equal(t, []string{"first.test", "second.test", "answer.test", "target.test"}, in.Domains)
		return slices.Contains(in.Domains, "second.test")
	})})
	packet, e := eventfixture.NetworkDatagram("192.0.2.53", "192.0.2.1", 18053, 41000, buffer.Bytes(), time.Unix(101, 0))
	require.NoError(t, e)
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Equal(t, 1, calls)
	require.Len(t, got, 1)
}
func TestDNSSelectionSplitTCPConfiguredPortPrecedenceAndCoalescedMessages(t *testing.T) {
	for _, port := range []uint16{18053, 22, 25, 80, 443} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			calls := 0
			r, d, s := dnsSelectedRuntime(t, []uint16{port}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(in DNSMessageSelectionInput) bool {
				calls++
				require.Equal(t, "tcp", in.Transport)
				return in.Metadata.QueryName == "selected.test"
			})})
			source := Source{NodeID: "edge"}
			seq := uint32(101)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, port, 100, true, nil, time.Unix(102, 0))))
			frames := append(canonicalDNSFrame(canonicalDNSPayload(t, 1, "rejected.test", false)), canonicalDNSFrame(canonicalDNSPayload(t, 2, "selected.test", false))...)
			for _, chunk := range [][]byte{frames[:1], frames[1:7], frames[7:]} {
				require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, port, seq, false, chunk, time.Unix(103, 0))))
				seq += uint32(len(chunk))
			}
			got, _ := dnsReassemblyOutput(t, d, s)
			require.Equal(t, 2, calls)
			require.Len(t, got, 1)
			require.Equal(t, "selected.test", got[0].Query)
		})
	}
}
func TestDedicatedDNSTCPRequiresObservedSYN(t *testing.T) {
	const port = 18053
	frame := canonicalDNSFrame(canonicalDNSPayload(t, 3, "selected.test", false))
	source := Source{NodeID: "edge", CaptureEpoch: "session"}
	for _, tc := range []struct {
		name      string
		dedicated bool
		maxBytes  uint64
	}{
		{"generic", false, 0}, {"dedicated", true, 0}, {"bounded dedicated", true, 64 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg *DNSConfig
			if tc.dedicated {
				cfg = &DNSConfig{MaxRetainedBytes: tc.maxBytes}
			}
			r, d, sink := dnsSelectedRuntime(t, []uint16{port}, cfg)
			require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, port, 101, false, frame, time.Unix(100, 0))))
			got, notices := dnsReassemblyOutput(t, d, sink)
			if !tc.dedicated {
				require.Len(t, got, 1)
				return
			}
			require.Empty(t, got)
			require.Empty(t, notices)
			require.Empty(t, r.activeTCPFlows)
			require.EqualValues(t, 0, r.Stats().ReassemblyRejected)
			// A refused midstream packet still participates in connection accounting.
			r.EOF()
			require.NoError(t, d.Flush(t.Context()))
			sink.mu.Lock()
			var connections []events.ConnEvent
			for _, event := range sink.events {
				if conn, ok := event.(events.ConnEvent); ok {
					connections = append(connections, conn)
				}
			}
			sink.mu.Unlock()
			require.Len(t, connections, 1)
			require.EqualValues(t, 1, connections[0].OriginPackets+connections[0].ResponsePackets)
		})
	}
}

func TestDNSSelectionDedicatedPortsRejectHintAndMetadataOnly(t *testing.T) {
	calls := 0
	r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { calls++; return true })})
	payload := canonicalDNSPayload(t, 1, "forged.test", false)
	packet, e := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, 53, payload, time.Unix(104, 0))
	require.NoError(t, e)
	raw := dnsReassemblyCaptured(packet, "DNS")
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{raw}))
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{{TimestampNs: time.Unix(105, 0).UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.53", SrcPort: 41000, DstPort: 18053, Transport: "udp", Dns: &data.DNSMetadata{QueryName: "forged.test"}}}}))
	tcp := tcpPacket(t, 41000, 53, 100, true, canonicalDNSFrame(payload), time.Unix(106, 0))
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{dnsReassemblyCaptured(tcp, "DNS")}))
	got, notices := dnsReassemblyOutput(t, d, s)
	require.Zero(t, calls)
	require.Empty(t, got)
	require.Empty(t, notices)
	require.Empty(t, r.activeTCPFlows)
}
func TestDNSSelectionUDPOnlyRejectsTCPBeforeReassembly(t *testing.T) {
	calls := 0
	r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{UDPOnly: true, Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { calls++; return true })})
	payload := canonicalDNSPayload(t, 1, "udp.test", false)
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, tcpPacket(t, 41000, 18053, 100, true, canonicalDNSFrame(payload), time.Unix(107, 0))))
	require.Empty(t, r.activeTCPFlows)
	packet, e := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, 18053, payload, time.Unix(108, 0))
	require.NoError(t, e)
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
	got, _ := dnsReassemblyOutput(t, d, s)
	require.Equal(t, 1, calls)
	require.Len(t, got, 1)
}
func TestDNSSelectionConfigOwnershipAndExclusiveProfiles(t *testing.T) {
	cfg := &DNSConfig{}
	r, _, _ := dnsSelectedRuntime(t, []uint16{18053}, cfg)
	cfg.UDPOnly = true
	require.False(t, r.cfg.DNS.UDPOnly)
	_, e := New(Config{Dispatcher: r.cfg.Dispatcher, DNS: &DNSConfig{}, HTTP: &HTTPConfig{Ports: []uint16{80}, MaxHeaderBytes: 64}})
	require.ErrorContains(t, e, "mutually exclusive")
	require.False(t, DNSMessageSelectorFunc(nil).MatchDNSMessage(DNSMessageSelectionInput{}))
}

func TestDNSSelectionMalformedWireCannotEnterGate(t *testing.T) {
	expanded := dnsValidationQuestion(dnsValidationName(63, 63, 63, 61))
	expanded[4], expanded[5] = 0, 2
	expanded = append(expanded, 1, 'x', 0xc0, 12, 0, 1, 0, 1)
	for _, tc := range []struct {
		name string
		wire []byte
	}{
		{"short A", dnsValidationRR(1, []byte{192, 0, 2}, 6)},
		{"short AAAA", dnsValidationRR(28, make([]byte, 15), 6)},
		{"undeclared suffix", append(canonicalDNSPayload(t, 1, "invalid.test", false), 0)},
		{"expanded compressed name", expanded},
	} {
		for _, tcp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/tcp%t", tc.name, tcp), func(t *testing.T) {
				calls := 0
				r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(in DNSMessageSelectionInput) bool {
					calls++
					require.Equal(t, "barrier.test", in.Metadata.QueryName)
					return true
				})})
				good := canonicalDNSPayload(t, 2, "barrier.test", false)
				if tcp {
					payload := append(canonicalDNSFrame(tc.wire), canonicalDNSFrame(good)...)
					require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, tcpPacket(t, 41000, 18053, 100, true, payload, time.Unix(110, 0))))
				} else {
					for _, payload := range [][]byte{tc.wire, good} {
						packet, e := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, 18053, payload, time.Unix(110, 0))
						require.NoError(t, e)
						require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
					}
				}
				got, _ := dnsReassemblyOutput(t, d, s)
				require.Equal(t, 1, calls)
				require.Len(t, got, 1)
				require.Equal(t, "barrier.test", got[0].Query)
			})
		}
	}
}

func TestDNSSelectionRejectionPreservesIndependentConnectionOutput(t *testing.T) {
	r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { return false })})
	packet, e := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 41000, 18053, canonicalDNSPayload(t, 1, "rejected.test", false), time.Unix(111, 0))
	require.NoError(t, e)
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
	r.EOF()
	require.NoError(t, d.Flush(context.Background()))
	s.mu.Lock()
	defer s.mu.Unlock()
	connections := 0
	for _, event := range s.events {
		switch event.(type) {
		case events.ConnEvent:
			connections++
		case events.DNSEvent, events.NoticeEvent:
			t.Fatalf("rejected DNS produced %T", event)
		}
	}
	require.Positive(t, connections)
}

func TestDNSSelectionDedicatedProfileDoesNotForwardOtherApplicationMetadata(t *testing.T) {
	calls := 0
	r, d, s := dnsSelectedRuntime(t, []uint16{18053}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { calls++; return true })})
	for _, raw := range []*data.CapturedPacket{
		{TimestampNs: time.Unix(112, 0).UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.53", SrcPort: 41000, DstPort: 18053, Transport: "udp", Dns: &data.DNSMetadata{QueryName: "forged.test"}, Http: &data.HTTPMetadata{Method: "GET", Path: "/private", Host: "private.test"}, Tls: &data.TLSMetadata{HandshakeType: "ClientHello", Sni: "private.test"}, Email: &data.EmailMetadata{Subject: "private subject", MailFrom: "private@example.test"}}},
	} {
		require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{raw}))
	}
	r.EOF()
	require.NoError(t, d.Flush(context.Background()))
	require.Zero(t, calls)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, event := range s.events {
		switch event.(type) {
		case events.DNSEvent, events.HTTPEvent, events.TLSEvent, events.SMTPEvent, events.FileMetadataEvent, events.FileContentEvent, events.NoticeEvent:
			t.Fatalf("unvalidated application metadata produced %T", event)
		}
	}
}

func TestDNSSelectionDedicatedConflictingPortsDoNotEmitDHCPOrNTP(t *testing.T) {
	for _, transported := range []bool{false, true} {
		t.Run(fmt.Sprint(transported), func(t *testing.T) {
			calls := 0
			r, d, s := dnsSelectedRuntime(t, []uint16{67, 123}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { calls++; return false })})
			packets, e := eventfixture.NetworkMessages()
			require.NoError(t, e)
			for _, packet := range packets {
				if transported {
					raw := dnsReassemblyCaptured(packet, "DNS")
					raw.Metadata.Http = &data.HTTPMetadata{Method: "GET", Path: "/unselected"}
					raw.Metadata.Email = &data.EmailMetadata{Subject: "unselected"}
					raw.Metadata.Tls = &data.TLSMetadata{HandshakeType: "ClientHello", Sni: "unselected.test"}
					require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{raw}))
				} else {
					require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, packet))
				}
			}
			r.EOF()
			require.NoError(t, d.Flush(context.Background()))
			require.Zero(t, calls, "non-DNS datagrams must never enter DNS selector")
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, event := range s.events {
				switch event.Kind() {
				case events.KindDNS, events.KindDHCP, events.KindNTP, events.KindRADIUS, events.KindHTTP, events.KindSMTP, events.KindTLS, events.KindNotice, events.KindFileMetadata, events.KindFileContent:
					t.Fatalf("dedicated DNS profile produced unselected %s", event.Kind())
				}
			}
		})
	}
}

func TestDNSSelectionDedicatedPortDoesNotEmitRADIUS(t *testing.T) {
	f, e := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, e)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	reader, e := pcapgo.NewReader(f)
	require.NoError(t, e)
	wire, ci, e := reader.ReadPacketData()
	require.NoError(t, e)
	r, d, s := dnsSelectedRuntime(t, []uint16{1812}, &DNSConfig{Selector: DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { return false })})
	packet := gopacket.NewPacket(wire, reader.LinkType(), gopacket.Default)
	packet.Metadata().CaptureInfo = ci
	raw := &data.CapturedPacket{Data: wire, TimestampNs: ci.Timestamp.UnixNano(), LinkType: uint32(reader.LinkType()), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), Metadata: protocolmeta.Enrich(packet, nil, false)}
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "edge"}, []*data.CapturedPacket{raw}))
	r.EOF()
	require.NoError(t, d.Flush(context.Background()))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, event := range s.events {
		require.NotEqual(t, events.KindRADIUS, event.Kind())
	}
}
