package eventanalysis

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/flowid"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func parserIdentityRuntime(t *testing.T, expiry bool) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("parser-identity")
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, dispatcher.Register(sink))
	flowTimeout, halfOpen := time.Minute, time.Minute
	if expiry {
		flowTimeout, halfOpen = time.Second, time.Second
	}
	policy := eventconfig.Default()
	ssh := eventconfig.DefaultSSH()
	policy.SSH = &ssh
	runtime, err := New(Config{Dispatcher: dispatcher, Policy: &policy, Flow: flowid.Config{MaxEntries: 1, IdleTimeout: flowTimeout}, Connections: conntrack.Config{MaxFlows: 1, IdleTimeout: time.Minute, HalfOpenTimeout: halfOpen}})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(context.Background()))
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	return runtime, dispatcher, sink
}

func observeParserIdentity(t *testing.T, r *Runtime, source Source, info capture.PacketInfo, transported bool, hint string) {
	t.Helper()
	if transported {
		require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{dnsReassemblyCaptured(info, hint)}))
	} else {
		require.NoError(t, r.ObservePacket(source, info))
	}
}

func parserIdentityEvents(t *testing.T, dispatcher *events.Dispatcher, sink *memorySink) []events.Event {
	t.Helper()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return append([]events.Event(nil), sink.events...)
}

func parserIdentityRetiredTCP(t *testing.T, dispatcher *events.Dispatcher, sink *memorySink) events.ConnEvent {
	t.Helper()
	var connections []events.ConnEvent
	for _, event := range parserIdentityEvents(t, dispatcher, sink) {
		if connection, ok := event.(events.ConnEvent); ok && connection.Envelope().Flow.Protocol == flowid.ProtocolTCP {
			connections = append(connections, connection)
		}
	}
	require.Len(t, connections, 1, "the original summary must retire while its native parser remains active")
	require.NotEmpty(t, connections[0].Envelope().UID)
	return connections[0]
}

func parserIdentityPressure(t *testing.T, r *Runtime, source Source, at time.Time, transported bool) {
	t.Helper()
	info, err := eventfixture.NetworkDatagram("198.51.100.1", "198.51.100.2", 45000, 45001, []byte("pressure"), at)
	require.NoError(t, err)
	observeParserIdentity(t, r, source, info, transported, "udp")
}

func TestParserIdentityTLSKeepsRetiredOwnerAcrossCachePressureAndExpiry(t *testing.T) {
	for _, expiry := range []bool{false, true} {
		for _, transported := range []bool{false, true} {
			for _, nodeFallback := range []bool{false, true} {
				name := "pressure"
				if expiry {
					name = "expiry"
				}
				if transported {
					name += "/transported"
				} else {
					name += "/native"
				}
				if nodeFallback {
					name += "/capture-source-node-fallback"
				}
				t.Run(name, func(t *testing.T) {
					r, dispatcher, sink := parserIdentityRuntime(t, expiry)
					source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "physical"}
					if nodeFallback {
						source.NodeID = ""
					}
					at := time.Unix(51000, 0)
					hello := testClientHello()
					split := 5
					observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1000, true, nil, at), transported, "tls")
					observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1001, false, hello[:split], at.Add(time.Millisecond)), transported, "tls")
					parserIdentityPressure(t, r, source, at.Add(time.Second+time.Millisecond), transported)
					original := parserIdentityRetiredTCP(t, dispatcher, sink)
					require.Len(t, r.activeTCPFlows, 1)
					if expiry {
						require.Positive(t, r.identity.Stats().Expired)
						require.Positive(t, r.connections.Stats().Expired)
					} else {
						require.Positive(t, r.identity.Stats().Evictions)
						require.Positive(t, r.connections.Stats().Evictions)
					}
					completedAt := at.Add(2 * time.Second)
					observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], completedAt), transported, "tls")
					r.EOF()
					var completed []events.TLSEvent
					for _, event := range parserIdentityEvents(t, dispatcher, sink) {
						switch event := event.(type) {
						case events.TLSEvent:
							completed = append(completed, event)
						case events.ConnEvent:
							if event.Envelope().Flow.Protocol == flowid.ProtocolTCP {
								require.Equal(t, original.Envelope().UID, event.Envelope().UID)
							}
						}
					}
					require.Len(t, completed, 1)
					require.Equal(t, original.Envelope().UID, completed[0].Envelope().UID)
					require.Equal(t, original.Envelope().CommunityID, completed[0].Envelope().CommunityID)
					require.True(t, completedAt.Equal(completed[0].Envelope().Timestamp))
					require.Empty(t, r.activeTCPFlows)
				})
			}
		}
	}
}

func parserIdentityTCP(t *testing.T, reverse bool, sp, dp uint16, sequence uint32, syn bool, payload string, at time.Time) capture.PacketInfo {
	t.Helper()
	info, err := eventfixture.SSHSegment(!reverse, layers.TCP{SrcPort: layers.TCPPort(sp), DstPort: layers.TCPPort(dp), Seq: sequence, SYN: syn, ACK: !syn}, []byte(payload), at)
	require.NoError(t, err)
	return info
}

func parserIdentityMappedIPv6TCP(t *testing.T, sequence uint32, syn bool, payload []byte, at time.Time) capture.PacketInfo {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolTCP, SrcIP: net.ParseIP("::ffff:192.0.2.1").To16(), DstIP: net.ParseIP("::ffff:192.0.2.2").To16()}
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 443, Seq: sequence, SYN: syn, ACK: !syn, Window: 65535}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data()), Length: len(packet.Data())}
	require.Equal(t, layers.EndpointIPv6, packet.NetworkLayer().NetworkFlow().Src().EndpointType())
	require.Len(t, packet.NetworkLayer().NetworkFlow().Src().Raw(), net.IPv6len)
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "mapped-v6"}
}

func TestParserIdentityMappedIPv6KeepsActualNativeGeneration(t *testing.T) {
	for _, transported := range []bool{false, true} {
		name := "native"
		if transported {
			name = "transported"
		}
		t.Run(name, func(t *testing.T) {
			r, dispatcher, sink := parserIdentityRuntime(t, false)
			source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "physical", InterfaceName: "mapped-v6"}
			at := time.Unix(57000, 0)
			hello, split := testClientHello(), 5
			observeParserIdentity(t, r, source, parserIdentityMappedIPv6TCP(t, 1000, true, nil, at), transported, "tls")
			observeParserIdentity(t, r, source, parserIdentityMappedIPv6TCP(t, 1001, false, hello[:split], at.Add(time.Millisecond)), transported, "tls")
			parserIdentityPressure(t, r, source, at.Add(2*time.Millisecond), transported)
			original := parserIdentityRetiredTCP(t, dispatcher, sink)
			require.True(t, original.Envelope().Flow.SourceAddress.Is4(), "the IPv6 endpoint formatter exposes mapped addresses as IPv4 text")
			require.Positive(t, r.identity.Stats().Evictions)
			require.Positive(t, r.connections.Stats().Evictions)
			require.Len(t, r.activeTCPFlows, 1)
			completedAt := at.Add(3 * time.Millisecond)
			observeParserIdentity(t, r, source, parserIdentityMappedIPv6TCP(t, 1001+uint32(split), false, hello[split:], completedAt), transported, "tls")
			r.EOF()
			var completed []events.TLSEvent
			for _, event := range parserIdentityEvents(t, dispatcher, sink) {
				switch event := event.(type) {
				case events.TLSEvent:
					completed = append(completed, event)
				case events.ConnEvent:
					if event.Envelope().Flow.Protocol == flowid.ProtocolTCP {
						require.Equal(t, original.Envelope().UID, event.Envelope().UID)
					}
				}
			}
			require.Len(t, completed, 1)
			require.Equal(t, original.Envelope().UID, completed[0].Envelope().UID)
			require.Equal(t, original.Envelope().CommunityID, completed[0].Envelope().CommunityID)
			require.True(t, completedAt.Equal(completed[0].Envelope().Timestamp))
		})
	}
}

func TestParserIdentityHTTPAtEOFRetainsIdentityAfterActiveEntryDeletion(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "original direction"
		if reverse {
			name = "reverse half"
		}
		t.Run(name, func(t *testing.T) {
			r, dispatcher, sink := parserIdentityRuntime(t, false)
			source := Source{NodeID: "node", CaptureSource: "physical"}
			at := time.Unix(52000, 0)
			if reverse {
				observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 40000, 80, 1000, true, "", at), false, "http")
			} else {
				observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, 9000, true, "", at), false, "http")
			}
			bodyAt := at.Add(time.Millisecond)
			response := "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nretained body"
			observeParserIdentity(t, r, source, parserIdentityTCP(t, reverse, 80, 40000, 9001, false, response, bodyAt), false, "http")
			parserIdentityPressure(t, r, source, at.Add(2*time.Millisecond), false)
			original := parserIdentityRetiredTCP(t, dispatcher, sink)
			for _, event := range parserIdentityEvents(t, dispatcher, sink) {
				require.NotEqual(t, events.KindHTTP, event.Kind(), "close-delimited response is pending until EOF")
			}
			r.EOF()
			require.Empty(t, r.activeTCPFlows)
			var http []events.HTTPEvent
			for _, event := range parserIdentityEvents(t, dispatcher, sink) {
				if event, ok := event.(events.HTTPEvent); ok {
					http = append(http, event)
				}
			}
			require.Len(t, http, 1)
			require.Equal(t, original.Envelope().UID, http[0].Envelope().UID)
			require.EqualValues(t, len("retained body"), http[0].ResponseBodyLength)
			require.True(t, bodyAt.Equal(http[0].Envelope().Timestamp))
		})
	}
}

func TestParserIdentitySSHAtEOFRetainsIdentityAfterActiveEntryDeletion(t *testing.T) {
	r, dispatcher, sink := parserIdentityRuntime(t, false)
	source := Source{NodeID: "node", CaptureSource: "physical"}
	at := time.Unix(53000, 0)
	observeSSHSegment(t, r, source, true, layers.TCP{Seq: 1000, SYN: true}, nil, at, false)
	bannerAt := at.Add(time.Millisecond)
	observeSSHSegment(t, r, source, true, layers.TCP{Seq: 1001, ACK: true}, []byte("SSH-2.0-retained\r\n"), bannerAt, false)
	parserIdentityPressure(t, r, source, at.Add(2*time.Millisecond), false)
	original := parserIdentityRetiredTCP(t, dispatcher, sink)
	r.EOF()
	require.Empty(t, r.activeTCPFlows)
	ssh := sshOutput(t, dispatcher, sink)
	require.Len(t, ssh, 2)
	require.Equal(t, events.SSHStatusBanner, ssh[0].Status)
	require.Equal(t, events.SSHStatusPartial, ssh[1].Status)
	for _, event := range ssh {
		require.Equal(t, original.Envelope().UID, event.Envelope().UID)
		require.True(t, bannerAt.Equal(event.Envelope().Timestamp))
	}
}

func TestParserIdentityReplacementSYNSeparatesGenerationButRetransmitDoesNot(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		name := "same SYN retransmission"
		if replacement {
			name = "replacement SYN"
		}
		t.Run(name, func(t *testing.T) {
			r, dispatcher, sink := parserIdentityRuntime(t, false)
			source := Source{NodeID: "node", CaptureSource: "physical"}
			at := time.Unix(54000, 0)
			observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, 1000, true, "", at), false, "http")
			response := "HTTP/1.0 200 OK\r\n\r\nold body"
			observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, 1001, false, response, at.Add(time.Millisecond)), false, "http")
			parserIdentityPressure(t, r, source, at.Add(2*time.Millisecond), false)
			original := parserIdentityRetiredTCP(t, dispatcher, sink)
			sequence := uint32(1000)
			if replacement {
				sequence = 50000
			}
			observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, sequence, true, "", at.Add(3*time.Millisecond)), false, "http")
			if replacement {
				observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, sequence+1, false, "HTTP/1.0 200 OK\r\n\r\nnew body", at.Add(4*time.Millisecond)), false, "http")
			}
			r.EOF()
			var http []events.HTTPEvent
			for _, event := range parserIdentityEvents(t, dispatcher, sink) {
				if event, ok := event.(events.HTTPEvent); ok {
					http = append(http, event)
				}
			}
			if replacement {
				require.Len(t, http, 2)
				require.NotEqual(t, http[0].Envelope().UID, http[1].Envelope().UID)
				require.Equal(t, http[0].Envelope().CommunityID, http[1].Envelope().CommunityID)
			} else {
				require.Len(t, http, 1)
			}
			require.Equal(t, original.Envelope().UID, http[0].Envelope().UID)
			require.True(t, at.Add(time.Millisecond).Equal(http[0].Envelope().Timestamp))
		})
	}
}

func TestParserIdentityMetadataOnlyContinuationCannotRelabelActiveGeneration(t *testing.T) {
	for _, spelling := range []struct{ name, source, destination string }{
		{"ordinary IPv4", "192.0.2.1", "192.0.2.2"},
		{"mapped IPv4", "::ffff:192.0.2.1", "::ffff:192.0.2.2"},
		{"mixed mapped source", "::ffff:192.0.2.1", "192.0.2.2"},
		{"mixed mapped destination", "192.0.2.1", "::ffff:192.0.2.2"},
	} {
		t.Run(spelling.name, func(t *testing.T) {
			r, dispatcher, sink := parserIdentityRuntime(t, false)
			source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "physical", CheckedEncapsulationScope: associationObservationScope(t, observationscope.Facts{EncapsulationKnown: true})}
			at := time.Unix(55000, 0)
			hello := testClientHello()
			split := 5
			observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1000, true, nil, at), false, "tls")
			observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1001, false, hello[:split], at.Add(time.Millisecond)), false, "tls")
			parserIdentityPressure(t, r, source, at.Add(2*time.Millisecond), false)
			original := parserIdentityRetiredTCP(t, dispatcher, sink)
			lookups := r.identity.Stats().Lookups
			// Metadata-only compatibility supplies a tuple label, never parser bytes.
			// It cannot replace the identity of an existing bounded native generation.
			require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{{TimestampNs: at.Add(3 * time.Millisecond).UnixNano(), InterfaceName: "fixture", Metadata: &data.PacketMetadata{SrcIp: spelling.source, DstIp: spelling.destination, SrcPort: 40000, DstPort: 443, Transport: "tcp"}}}))
			require.Equal(t, lookups, r.identity.Stats().Lookups)
			completedAt := at.Add(4 * time.Millisecond)
			observeParserIdentity(t, r, source, tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], completedAt), false, "tls")
			r.EOF()
			completed := 0
			for _, event := range parserIdentityEvents(t, dispatcher, sink) {
				if event, ok := event.(events.TLSEvent); ok {
					completed++
					require.Equal(t, original.Envelope().UID, event.Envelope().UID)
					require.True(t, completedAt.Equal(event.Envelope().Timestamp))
				}
				if event, ok := event.(events.ConnEvent); ok && event.Envelope().Flow.Protocol == flowid.ProtocolTCP {
					require.Equal(t, original.Envelope().UID, event.Envelope().UID)
				}
			}
			require.Equal(t, 1, completed)

		})
	}
}

func TestParserIdentitySupersededCompletionCannotLabelSameUIDSuccessor(t *testing.T) {
	for _, boundary := range []string{"ordinary EOF", "same SYN retransmission", "replacement SYN"} {
		t.Run(boundary, func(t *testing.T) {
			r, dispatcher, sink := parserIdentityRuntime(t, false)
			// Keep the cache/native parser longer than a half-open physical summary.
			// A replacement can therefore legitimately receive the same cached UID.
			r.cfg.Flow.MaxEntries = 4
			r.cfg.Connections.MaxFlows = 4
			r.cfg.Connections.HalfOpenTimeout = time.Second
			r.cfg.Policy.Inventory.Enabled = true
			r.cfg.Policy.Inventory.LocalCIDRs = []string{"192.0.2.0/24"}
			require.NoError(t, r.Reset())
			source := Source{NodeID: "node", CaptureSource: "physical"}
			at := time.Unix(56000, 0)
			observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, 1000, true, "", at), true, "pending")
			bodyAt := at.Add(time.Millisecond)
			observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, 1001, false, "HTTP/1.0 200 OK\r\n\r\nold body", bodyAt), true, "pending")
			if boundary != "ordinary EOF" {
				r.Expire(at.Add(2 * time.Second))
				require.EqualValues(t, 1, r.identity.Stats().Size)
				require.Zero(t, r.identity.Stats().Expired)
				require.EqualValues(t, 1, r.connections.Stats().Expired)
				require.Len(t, r.activeTCPFlows, 1)
				parserIdentityRetiredTCP(t, dispatcher, sink)
				sequence := uint32(1000)
				if boundary == "replacement SYN" {
					sequence = 50000
				}
				observeParserIdentity(t, r, source, parserIdentityTCP(t, false, 80, 40000, sequence, true, "", at.Add(2*time.Second)), true, "successor")
			}
			r.EOF()
			var http []events.HTTPEvent
			var connections []events.ConnEvent
			for _, event := range parserIdentityEvents(t, dispatcher, sink) {
				switch event := event.(type) {
				case events.HTTPEvent:
					http = append(http, event)
				case events.ConnEvent:
					if event.Envelope().Flow.Protocol == flowid.ProtocolTCP {
						connections = append(connections, event)
					}
				case events.KnownServiceEvent:
					if boundary == "replacement SYN" {
						require.NotEqual(t, "http", event.Protocol, "superseded parser cannot grant successor inventory evidence")
					}
				}
			}
			require.Len(t, http, 1, "retired parser still publishes its own valid close-delimited product")
			require.True(t, bodyAt.Equal(http[0].Envelope().Timestamp))
			require.EqualValues(t, len("old body"), http[0].ResponseBodyLength)
			expectedConnections := 2
			if boundary == "ordinary EOF" {
				expectedConnections = 1
			}
			require.Len(t, connections, expectedConnections)
			for _, connection := range connections {
				require.Equal(t, http[0].Envelope().UID, connection.Envelope().UID, "the cache UID intentionally survives this replacement")
			}
			current := connections[len(connections)-1]
			if boundary == "replacement SYN" {
				require.Equal(t, "successor", current.Service)
				require.True(t, at.Add(2*time.Second).Equal(current.Envelope().Timestamp))
			} else {
				require.Equal(t, "HTTP", current.Service, "current generation completion retains its own summary-label authority")
			}
		})
	}
}
