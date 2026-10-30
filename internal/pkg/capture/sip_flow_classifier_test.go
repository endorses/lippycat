package capture

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testUDPPacketInfo(payload string) PacketInfo {
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 5060, DstPort: 5060}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		panic(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(payload)); err != nil {
		panic(err)
	}
	return PacketInfo{Packet: gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)}
}

func TestPacketBufferPriorityLaneAccounting(t *testing.T) {
	newUnmergedBuffer := func(regularCap, sipCap int) *PacketBuffer {
		return &PacketBuffer{
			ch:       make(chan PacketInfo, regularCap),
			sipCh:    make(chan PacketInfo, sipCap),
			ctx:      context.Background(),
			sipFlows: newTCPSIPFlowClassifier(),
		}
	}
	regular := testUDPPacketInfo("ordinary payload")
	sip := testUDPPacketInfo("INVITE sip:x@example.invalid SIP/2.0\r\n")

	t.Run("regular saturation does not drop SIP within lane capacity", func(t *testing.T) {
		pb := newUnmergedBuffer(1, 4)
		require.True(t, pb.Send(regular))
		assert.False(t, pb.Send(regular))
		for i := 0; i < cap(pb.sipCh); i++ {
			assert.True(t, pb.Send(sip))
		}
		assert.Equal(t, int64(1), pb.GetDropped())
		assert.Zero(t, pb.GetSIPDropped())
		assert.Equal(t, int64(4), pb.GetSIPClassified())
	})

	t.Run("priority exhaustion is attributed only after fallback fills", func(t *testing.T) {
		pb := newUnmergedBuffer(1, 1)
		require.True(t, pb.Send(sip))
		require.True(t, pb.Send(sip), "full priority lane falls back to regular lane")
		assert.False(t, pb.Send(sip))
		assert.Zero(t, pb.GetDropped())
		assert.Equal(t, int64(1), pb.GetSIPDropped())
		assert.Equal(t, int64(3), pb.GetSIPClassified())
	})
}

func testIPv4(src, dst string) *layers.IPv4 {
	return &layers.IPv4{SrcIP: net.ParseIP(src), DstIP: net.ParseIP(dst)}
}

func testTCP(src, dst uint16, payload string) *layers.TCP {
	return &layers.TCP{
		SrcPort:   layers.TCPPort(src),
		DstPort:   layers.TCPPort(dst),
		BaseLayer: layers.BaseLayer{Payload: []byte(payload)},
	}
}

func reverseIPv4(ip *layers.IPv4) *layers.IPv4 {
	return testIPv4(ip.DstIP.String(), ip.SrcIP.String())
}

func reverseTCP(tcp *layers.TCP, payload string) *layers.TCP {
	return testTCP(uint16(tcp.DstPort), uint16(tcp.SrcPort), payload)
}

func TestTCPSIPFlowClassifierPacketLocalPromotionAndBidirectionalContinuation(t *testing.T) {
	c := newTCPSIPFlowClassifier()
	now := time.Unix(100, 0)
	ip := testIPv4("192.0.2.10", "198.51.100.20")
	tcp := testTCP(41000, 5060, "INVITE sip:user@example.invalid SI")

	assert.False(t, c.classify(ip, tcp, now))
	tcp.BaseLayer.Payload = []byte("P/2.0\r\n")
	assert.False(t, c.classify(ip, tcp, now.Add(time.Millisecond)), "split payloads are not application reassembled")
	tcp.BaseLayer.Payload = []byte("INVITE sip:user@example.invalid SIP/2.0\r\n")
	require.True(t, c.classify(ip, tcp, now.Add(time.Millisecond)))

	// Once promoted, header/body continuations and the reverse response direction
	// remain protected even when an individual segment has no recognizable start.
	tcp.BaseLayer.Payload = []byte("Content-Length: 4\r\n\r\nbody")
	assert.True(t, c.classify(ip, tcp, now.Add(2*time.Millisecond)))
	assert.True(t, c.classify(reverseIPv4(ip), reverseTCP(tcp, "SIP/2.0 200 OK\r\n"), now.Add(3*time.Millisecond)))
	assert.True(t, c.classify(reverseIPv4(ip), reverseTCP(tcp, "response-body"), now.Add(4*time.Millisecond)))
}

func TestTCPSIPFlowClassifierLongSplitStartLine(t *testing.T) {
	c := newTCPSIPFlowClassifier()
	now := time.Unix(150, 0)
	ip := testIPv4("192.0.2.10", "198.51.100.20")
	assert.False(t, c.classify(ip, testTCP(41001, 5060, "INVITE sip:"+strings.Repeat("a", 700)), now))
	assert.False(t, c.classify(ip, testTCP(41001, 5060, "@example.invalid SIP/2.0\r\n"), now.Add(time.Millisecond)), "no concatenated prefix retention")
}

func TestTCPSIPFlowClassifierCloseExpiryAndTupleReuse(t *testing.T) {
	tests := []struct {
		name string
		flag func(*layers.TCP)
	}{
		{name: "FIN", flag: func(tcp *layers.TCP) { tcp.FIN = true }},
		{name: "RST", flag: func(tcp *layers.TCP) { tcp.RST = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTCPSIPFlowClassifier()
			now := time.Unix(200, 0)
			ip := testIPv4("192.0.2.1", "192.0.2.2")
			tcp := testTCP(42000, 5060, "INVITE sip:u@example.invalid SIP/2.0\r\n")
			require.True(t, c.classify(ip, tcp, now))

			closing := testTCP(42000, 5060, "last-body-bytes")
			tt.flag(closing)
			assert.True(t, c.classify(ip, closing, now.Add(time.Second)), "closing payload is classified before eviction")
			assert.False(t, c.classify(ip, testTCP(42000, 5060, "unrelated reused tuple"), now.Add(2*time.Second)))
		})
	}

	t.Run("idle expiry", func(t *testing.T) {
		c := newTCPSIPFlowClassifier()
		c.idleTimeout = time.Second
		now := time.Unix(300, 0)
		ip := testIPv4("203.0.113.1", "203.0.113.2")
		require.True(t, c.classify(ip, testTCP(43000, 5060, "OPTIONS sip:u@example.invalid SIP/2.0\r\n"), now))
		assert.False(t, c.classify(ip, testTCP(43000, 5060, "expired continuation"), now.Add(time.Second+time.Nanosecond)))
	})

	for _, handshake := range []struct {
		name string
		ack  bool
	}{
		{name: "fresh SYN"},
		{name: "fresh SYN-ACK after missed SYN", ack: true},
	} {
		t.Run(handshake.name, func(t *testing.T) {
			c := newTCPSIPFlowClassifier()
			now := time.Unix(400, 0)
			ip := testIPv4("203.0.113.3", "203.0.113.4")
			require.True(t, c.classify(ip, testTCP(44000, 5060, "BYE sip:u@example.invalid SIP/2.0\r\n"), now))
			syn := testTCP(44000, 5060, "")
			syn.SYN = true
			syn.ACK = handshake.ack
			assert.Equal(t, handshake.ack, c.classify(ip, syn, now.Add(time.Second)), "SYN-ACK protects existing connection without resetting it")
			assert.Equal(t, handshake.ack, c.classify(ip, testTCP(44000, 5060, "new connection data"), now.Add(2*time.Second)), "SYN-ACK preserves existing promotion")
		})
	}
}

func TestTCPSIPFlowClassifierCanonicalKeysIPv4AndIPv6(t *testing.T) {
	tests := []struct {
		name    string
		forward gopacket.NetworkLayer
		reverse gopacket.NetworkLayer
	}{
		{"IPv4", testIPv4("192.0.2.30", "198.51.100.40"), testIPv4("198.51.100.40", "192.0.2.30")},
		{"IPv6", &layers.IPv6{SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}, &layers.IPv6{SrcIP: net.ParseIP("2001:db8::2"), DstIP: net.ParseIP("2001:db8::1")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTCPSIPFlowClassifier()
			now := time.Unix(500, 0)
			require.True(t, c.classify(tt.forward, testTCP(45000, 5060, "REGISTER sip:x@example.invalid SIP/2.0\r\n"), now))
			assert.True(t, c.classify(tt.reverse, testTCP(5060, 45000, "continuation"), now.Add(time.Millisecond)))
			assert.Len(t, c.flows, 1)
		})
	}
}

func TestTCPSIPFlowClassifierBoundedPromotionState(t *testing.T) {
	c, err := newTCPSIPFlowClassifierWithConfig(SIPPriorityConfig{PromotionMaxFlows: 32, PartialPrefixHints: true})
	require.NoError(t, err)
	now := time.Unix(600, 0)
	for i := 0; i < 1000; i++ {
		ip := testIPv4("192.0.2.1", net.IPv4(198, 51, byte(i>>8), byte(i)).String())
		assert.True(t, c.classify(ip, testTCP(uint16(10000+i%50000), 443, "I"), now.Add(time.Duration(i))))
	}
	require.LessOrEqual(t, len(c.flows), c.maxEntries)
	assert.Len(t, c.activity, len(c.flows), "one bounded heap entry per retained promotion")
	stats, active := c.snapshot(now.Add(time.Second))
	assert.Equal(t, c.maxEntries, active)
	assert.Greater(t, stats.CapacityEvictions, uint64(0))
}

func TestTCPSIPFlowClassifierSnapshotExpiresInactiveFlows(t *testing.T) {
	c := newTCPSIPFlowClassifier()
	c.idleTimeout = time.Second
	now := time.Unix(650, 0)
	ip := testIPv4("192.0.2.1", "198.51.100.1")
	require.True(t, c.classify(ip, testTCP(41000, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n"), now))

	stats, active := c.snapshot(now.Add(time.Second + time.Nanosecond))
	assert.Zero(t, active)
	assert.Equal(t, uint64(1), stats.IdleExpirations)
}

func TestTCPSIPFlowClassifierConcurrent(t *testing.T) {
	c := newTCPSIPFlowClassifier()
	c.maxEntries = 128
	now := time.Unix(700, 0)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		worker := worker
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				ip := testIPv4("192.0.2.1", net.IPv4(203, 0, byte(worker), byte(i)).String())
				payload := "not SIP"
				if i%10 == 0 {
					payload = "INVITE sip:x@example.invalid SIP/2.0\r\n"
				}
				c.classify(ip, testTCP(uint16(20000+i), 5060, payload), now.Add(time.Duration(i)))
			}
		}()
	}
	wg.Wait()
	assert.LessOrEqual(t, len(c.flows), c.maxEntries)
}

func BenchmarkTCPSIPFlowClassifier(b *testing.B) {
	b.Run("promoted-hit", func(b *testing.B) {
		c := newTCPSIPFlowClassifier()
		ip := testIPv4("192.0.2.1", "192.0.2.2")
		tcp := testTCP(46000, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n")
		now := time.Unix(800, 0)
		require.True(b, c.classify(ip, tcp, now))
		tcp.BaseLayer.Payload = []byte("body")
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			c.classify(ip, tcp, now)
		}
	})

	b.Run("new-flow-miss", func(b *testing.B) {
		c := newTCPSIPFlowClassifier()
		c.maxEntries = 1024
		ip := &layers.IPv4{SrcIP: net.IP{192, 0, 2, 1}, DstIP: net.IP{198, 51, 0, 0}}
		tcp := testTCP(47000, 443, "INVITE sip:x@example.invalid SIP/2.0\r\n")
		now := time.Unix(900, 0)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			ip.DstIP[2] = byte(uint32(i) >> 8)
			ip.DstIP[3] = byte(i)
			tcp.SrcPort = layers.TCPPort(1024 + (i/65536)%64000)
			c.classify(ip, tcp, now)
		}
	})

	b.Run("full-cache-eviction", func(b *testing.B) {
		c := newTCPSIPFlowClassifier()
		c.maxEntries = 1024
		ip := &layers.IPv4{SrcIP: net.IP{192, 0, 2, 1}, DstIP: net.IP{198, 51, 0, 0}}
		tcp := testTCP(47000, 443, "INVITE sip:x@example.invalid SIP/2.0\r\n")
		now := time.Unix(1000, 0)
		for i := 0; i < c.maxEntries; i++ {
			ip.DstIP[2] = byte(i >> 8)
			ip.DstIP[3] = byte(i)
			c.classify(ip, tcp, now)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			flow := i + c.maxEntries
			ip.DstIP[2] = byte(flow >> 8)
			ip.DstIP[3] = byte(flow)
			tcp.SrcPort = layers.TCPPort(1024 + (flow/65536)%64000)
			c.classify(ip, tcp, now)
		}
	})
}

func TestSIPPriorityConfigOwnedDefaultsAndValidation(t *testing.T) {
	defaults, err := (SIPPriorityConfig{}).Resolve()
	require.NoError(t, err)
	assert.Equal(t, 4096, defaults.PromotionMaxFlows)
	assert.Equal(t, 120*time.Second, defaults.PromotionIdleTimeout)
	assert.Equal(t, []uint16{5060}, defaults.CleartextPorts)
	for _, invalid := range []SIPPriorityConfig{{PromotionMaxFlows: -1}, {PromotionIdleTimeout: -time.Second}, {CleartextPorts: []uint16{0}}} {
		_, err := invalid.Resolve()
		require.Error(t, err)
	}
	ports := []uint16{5060, 5070, 5060}
	resolved, err := (SIPPriorityConfig{CleartextPorts: ports}).Resolve()
	require.NoError(t, err)
	ports[0] = 9999
	assert.Equal(t, []uint16{5060, 5070}, resolved.CleartextPorts)
	clone := resolved.Clone()
	clone.CleartextPorts[0] = 9999
	assert.Equal(t, uint16(5060), resolved.CleartextPorts[0])
	empty, err := (SIPPriorityConfig{CleartextPorts: []uint16{}}).Resolve()
	require.NoError(t, err)
	require.NotNil(t, empty.CleartextPorts)
	assert.Empty(t, empty.CleartextPorts)
}

func TestTCPSIPFlowClassifierHintsArePacketLocalAndOptIn(t *testing.T) {
	ip := testIPv4("192.0.2.1", "192.0.2.2")
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name    string
		config  SIPPriorityConfig
		payload string
		port    uint16
		want    bool
	}{
		{"default partial", SIPPriorityConfig{}, "INV", 5060, false},
		{"default port", SIPPriorityConfig{}, "random", 5060, false},
		{"partial enabled", SIPPriorityConfig{PartialPrefixHints: true}, "INV", 4000, true},
		{"port enabled", SIPPriorityConfig{PortHints: true}, "random", 5060, true},
		{"TLS port excluded", SIPPriorityConfig{PortHints: true}, "random", 5061, false},
		{"explicit port", SIPPriorityConfig{PortHints: true, CleartextPorts: []uint16{5070}}, "random", 5070, true},
		{"empty ports", SIPPriorityConfig{PortHints: true, CleartextPorts: []uint16{}}, "random", 5060, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newTCPSIPFlowClassifierWithConfig(tc.config)
			require.NoError(t, err)
			assert.Equal(t, tc.want, c.classify(ip, testTCP(40000, tc.port, tc.payload), now))
			assert.Equal(t, map[bool]int{true: 1, false: 0}[tc.want], len(c.flows))
		})
	}
	c := newTCPSIPFlowClassifier()
	for i := 0; i < 100; i++ {
		assert.False(t, c.classify(ip, testTCP(uint16(40000+i), 443, "ordinary"), now))
	}
	assert.Empty(t, c.flows)
	assert.Empty(t, c.activity)
}

func TestTCPSIPFlowClassifierQualifyingRefreshAndInclusiveHighWaterExpiry(t *testing.T) {
	ip := testIPv4("192.0.2.1", "192.0.2.2")
	now := time.Unix(2000, 0)
	c, err := newTCPSIPFlowClassifierWithConfig(SIPPriorityConfig{PromotionIdleTimeout: time.Second})
	require.NoError(t, err)
	sip := testTCP(40000, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n")
	require.True(t, c.classify(ip, sip, now))
	ack := testTCP(40000, 5060, "")
	ack.ACK = true
	assert.True(t, c.classify(ip, ack, now.Add(time.Second/2)), "existing control priority does not refresh activity")
	assert.False(t, c.classify(ip, testTCP(40000, 5060, "body"), now.Add(time.Second)), "ACK cannot refresh; expiry precedes continuation at exact deadline")
	require.True(t, c.classify(ip, sip, now.Add(2*time.Second)))
	require.True(t, c.classify(reverseIPv4(ip), testTCP(5060, 40000, "body"), now.Add(2500*time.Millisecond)))
	assert.True(t, c.classify(ip, testTCP(40000, 5060, "body"), now.Add(3*time.Second)), "bidirectional nonempty continuation refreshes")
	stats, active := c.snapshot(now.Add(4 * time.Second))
	assert.Zero(t, active)
	assert.Equal(t, uint64(2), stats.IdleExpirations)
	assert.False(t, c.classify(ip, testTCP(40000, 5060, "body"), now.Add(2*time.Second)), "backward input cannot revive expired promotion")
}

func TestTCPSIPFlowClassifierDeterministicLeastActiveEviction(t *testing.T) {
	ip := testIPv4("192.0.2.1", "192.0.2.2")
	now := time.Unix(3000, 0)
	c, err := newTCPSIPFlowClassifierWithConfig(SIPPriorityConfig{PromotionMaxFlows: 2})
	require.NoError(t, err)
	promote := func(port uint16, at time.Time) {
		require.True(t, c.classify(ip, testTCP(port, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n"), at))
	}
	contains := func(port uint16) bool {
		key, _, ok := makeTCPSIPFlowKey(ip, testTCP(port, 5060, ""))
		require.True(t, ok)
		return c.flows[key] != nil
	}
	promote(40000, now)
	promote(40001, now)
	assert.True(t, c.classify(ip, testTCP(40000, 5060, "body"), now))
	promote(40002, now)
	assert.False(t, contains(40000), "equal-time refresh retains insertion tie-break")
	assert.True(t, contains(40001))
	assert.True(t, contains(40002))
	assert.True(t, c.classify(ip, testTCP(40001, 5060, "body"), now.Add(time.Second)))
	promote(40003, now.Add(time.Second))
	assert.False(t, contains(40002), "least-active time precedes insertion tie-break")
	assert.True(t, contains(40001))
	assert.True(t, contains(40003))
	assert.Equal(t, uint64(2), c.stats.CapacityEvictions)
	c.clear()
	assert.Empty(t, c.flows)
	assert.Empty(t, c.activity)
}

func TestTCPSIPFlowClassifierTerminalPacketsDoNotRetainState(t *testing.T) {
	ip := testIPv4("192.0.2.1", "192.0.2.2")
	now := time.Unix(4000, 0)
	for _, rst := range []bool{false, true} {
		c := newTCPSIPFlowClassifier()
		tcp := testTCP(40000, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n")
		tcp.RST = rst
		tcp.FIN = !rst
		assert.True(t, c.classify(ip, tcp, now))
		assert.Empty(t, c.flows)
		assert.Empty(t, c.activity)
	}
}

func TestTCPSIPFlowClassifierScopedKeysAndAggregateQuota(t *testing.T) {
	now := time.Unix(5000, 0)
	ip := testIPv4("192.0.2.1", "192.0.2.2")
	scope := func(f observationscope.Facts) observationscope.Scope {
		s, err := observationscope.New(f)
		require.NoError(t, err)
		return s
	}
	a := scope(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "one", InterfaceName: "mirror-a", ObservationDomainKnown: true})
	mirrored := scope(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "one", InterfaceName: "mirror-b", InterfaceIndexKnown: true, InterfaceIndex: 4, ObservationDomainKnown: true})
	others := []observationscope.Scope{
		scope(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "two", ObservationDomainKnown: true}),
		scope(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "one"}),
		scope(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "one", ObservationDomainKnown: true, ObservationDomain: 1}),
		scope(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "one", ObservationDomainKnown: true, FileArgumentIndexKnown: true}),
	}
	c, err := newTCPSIPFlowClassifierWithConfig(SIPPriorityConfig{PromotionMaxFlows: 2})
	require.NoError(t, err)
	require.True(t, c.classifyScoped(a, ip, testTCP(40000, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n"), now))
	assert.True(t, c.classifyScoped(mirrored, reverseIPv4(ip), testTCP(5060, 40000, "body"), now))
	for _, other := range others {
		assert.False(t, c.classifyScoped(other, ip, testTCP(40000, 5060, "body"), now))
		assert.True(t, c.classifyScoped(other, ip, testTCP(40000, 5060, "SIP/2.0 200 OK\r\n"), now))
		assert.LessOrEqual(t, len(c.flows), 2)
	}
	assert.Equal(t, uint64(3), c.stats.CapacityEvictions)
}

func TestTCPSIPFlowClassifierSnapshotCurrentDoesNotExpireReplay(t *testing.T) {
	c := newTCPSIPFlowClassifier()
	require.True(t, c.classify(testIPv4("192.0.2.1", "192.0.2.2"), testTCP(40000, 5060, "INVITE sip:x@example.invalid SIP/2.0\r\n"), time.Unix(1, 0)))
	stats, active := c.snapshotCurrent()
	assert.Equal(t, 1, active)
	assert.Zero(t, stats.IdleExpirations)
	assert.False(t, c.classify(nil, nil, time.Now()))
}

func TestTCPSIPFlowClassifierPacketIdentityFallback(t *testing.T) {
	now := time.Unix(6000, 0)
	c := newTCPSIPFlowClassifier()
	start := orderedTCPPacket(t, false, 1, "ack", "INVITE sip:x@example.invalid SIP/2.0\r\n")
	start.SourcePath = "input.pcapng"
	start.SourceIndex = 1
	start.SourceInterfaceID = 2
	require.True(t, c.classifyPacket(start, now))
	body := orderedTCPPacket(t, true, 100, "ack", "body")
	body.SourcePath = start.SourcePath
	body.SourceIndex = start.SourceIndex
	body.SourceInterfaceID = start.SourceInterfaceID
	assert.True(t, c.classifyPacket(body, now), "same input identity shares bidirectional promotion")
	other := body
	other.SourceIndex++
	assert.False(t, c.classifyPacket(other, now), "repeated same path arguments have separate identity")
	other = body
	other.SourceInterfaceID++
	assert.False(t, c.classifyPacket(other, now), "file interface namespaces remain separate")
	other = body
	other.SourcePath = "other.pcapng"
	assert.False(t, c.classifyPacket(other, now))
	assert.False(t, c.classifyPacket(orderedTCPPacket(t, true, 100, "ack", "body"), now), "live unavailable scope does not collide with file input")
	scope, err := observationscope.New(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "epoch"})
	require.NoError(t, err)
	stampedStart := orderedTCPPacket(t, false, 200, "ack", "SIP/2.0 200 OK\r\n")
	StampObservationScope(stampedStart.Packet, scope)
	require.True(t, c.classifyPacket(stampedStart, now))
	stampedBody := orderedTCPPacket(t, true, 300, "ack", "body")
	StampObservationScope(stampedBody.Packet, scope)
	assert.True(t, c.classifyPacket(stampedBody, now), "legacy packet stamp is used when PacketInfo scope is unavailable")
}

func TestTCPSIPFlowClassifierUDPHintsArePacketLocal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		config  SIPPriorityConfig
		payload string
		port    uint16
		want    bool
	}{
		{"complete start", SIPPriorityConfig{}, "INVITE sip:x@example.invalid SIP/2.0\r\n", 4000, true},
		{"no default port hint", SIPPriorityConfig{}, "ordinary", 5060, false},
		{"no TLS default", SIPPriorityConfig{PortHints: true}, "ordinary", 5061, false},
		{"cleartext hint", SIPPriorityConfig{PortHints: true}, "ordinary", 5060, true},
		{"configured port", SIPPriorityConfig{PortHints: true, CleartextPorts: []uint16{5070}}, "ordinary", 5070, true},
		{"no TCP partial hint", SIPPriorityConfig{PartialPrefixHints: true}, "INV", 4000, false},
		{"empty never hinted", SIPPriorityConfig{PortHints: true}, "", 5060, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := newTCPSIPFlowClassifierWithConfig(tc.config)
			require.NoError(t, err)
			udp := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(tc.port), BaseLayer: layers.BaseLayer{Payload: []byte(tc.payload)}}
			assert.Equal(t, tc.want, c.classifyUDP(udp))
			assert.Empty(t, c.flows)
			assert.Empty(t, c.activity)
			assert.False(t, c.classifyUDP(nil))
		})
	}
}
