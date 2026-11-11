package dns

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func nativeDNSPacket(t *testing.T, reverse bool, seq uint32, syn bool, payload []byte, at time.Time) gopacket.Packet {
	t.Helper()
	src, dst := net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.53")
	sp, dp := layers.TCPPort(42000), layers.TCPPort(53)
	if reverse {
		src, dst, sp, dp = dst, src, dp, sp
	}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	tcp := &layers.TCP{SrcPort: sp, DstPort: dp, Seq: seq, SYN: syn, ACK: reverse || !syn}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	p := gopacket.NewPacket(b.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	p.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(b.Bytes()), Length: len(b.Bytes()), InterfaceIndex: 7}
	return p
}
func nativeDNSFrame(t *testing.T, response bool, id uint16) []byte {
	p, _ := trackerPacket(t, response, true, 42000, []string{"native.test"}, time.Unix(1000, 0))
	b := append([]byte(nil), p.TransportLayer().LayerPayload()...)
	binary.BigEndian.PutUint16(b[2:4], id)
	return b
}
func nativeDNSHandshake(t *testing.T, q *QueryTracker, at time.Time) {
	scope := trackerScope(t, "edge", "eth0")
	q.ObserveTCP(scope, nativeDNSPacket(t, false, 100, true, nil, at), nil)
	q.ObserveTCP(scope, nativeDNSPacket(t, true, 900, true, nil, at), nil)
}
func TestNativeDNSTCPSplitFrameAndExactOriginalCorrelation(t *testing.T) {
	query, response := nativeDNSFrame(t, false, 42), nativeDNSFrame(t, true, 42)
	for split := 1; split < len(query); split++ {
		t.Run(string(rune('A'+split)), func(t *testing.T) {
			q := trackerFixture(t, TrackerConfig{})
			at := time.Unix(1000, 0)
			scope := trackerScope(t, "edge", "eth0")
			nativeDNSHandshake(t, q, at)
			require.Zero(t, q.ObserveTCP(scope, nativeDNSPacket(t, false, 101, false, query[:split], at), nil))
			require.Equal(t, 1, q.ObserveTCP(scope, nativeDNSPacket(t, false, 101+uint32(split), false, query[split:], at), func(o TCPObservation) {
				require.Equal(t, "native.test", o.Metadata.QueryName)
				require.Equal(t, len(query), o.FrameBytes)
				require.NotZero(t, o.Generation)
				require.Equal(t, scope, o.Scope)
			}))
			p := nativeDNSPacket(t, true, 901, false, response, at.Add(150*time.Millisecond))
			m := NewParser().Parse(p)
			require.True(t, q.ObserveCapturePacket(scope, p, m))
			require.True(t, m.CorrelatedQuery)
			require.Equal(t, int64(150), m.QueryResponseTimeMs)
			require.Equal(t, uint64(2), q.Stats().TCP.Completed)
			require.Zero(t, q.ObserveTCP(scope, p, nil)) // retransmission cannot duplicate a frame
			q.Stop()
			require.Zero(t, q.Stats().RetainedBytes)
		})
	}
}
func TestNativeDNSTCPCoalescedAndQueuedFinalByteIdentity(t *testing.T) {
	q := trackerFixture(t, TrackerConfig{})
	at := time.Unix(1000, 0)
	scope := trackerScope(t, "edge", "eth0")
	nativeDNSHandshake(t, q, at)
	a, b := nativeDNSFrame(t, false, 41), nativeDNSFrame(t, false, 42)
	combined := append(append([]byte(nil), a...), b...)
	require.Equal(t, 2, q.ObserveTCP(scope, nativeDNSPacket(t, false, 101, false, combined, at), nil))
	r := nativeDNSFrame(t, true, 42)
	split := 7
	// The final bytes arrived earlier as an out-of-order physical record.
	finalAt := at.Add(200 * time.Millisecond)
	require.Zero(t, q.ObserveTCP(scope, nativeDNSPacket(t, true, 901+uint32(split), false, r[split:], finalAt), nil))
	require.Equal(t, 1, q.ObserveTCP(scope, nativeDNSPacket(t, true, 901, false, r[:split], at.Add(250*time.Millisecond)), func(o TCPObservation) {
		require.True(t, o.Metadata.CorrelatedQuery)
		require.Equal(t, int64(200), o.Metadata.QueryResponseTimeMs)
		require.Equal(t, finalAt, o.CaptureInfo.Timestamp)
		require.Equal(t, 7, o.CaptureInfo.InterfaceIndex)
		require.Nil(t, o.CaptureInfo.AncillaryData)
	}))
	require.Equal(t, uint64(3), q.Stats().TCP.Completed)
}
func TestNativeDNSTCPScopeGenerationAndExpiry(t *testing.T) {
	q := trackerFixture(t, TrackerConfig{MaxAge: time.Second})
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	other := trackerScope(t, "edge", "eth1")
	nativeDNSHandshake(t, q, at)
	q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, nativeDNSFrame(t, false, 42), at), nil)
	q.ObserveTCP(other, nativeDNSPacket(t, true, 900, true, nil, at), nil)
	q.ObserveTCP(other, nativeDNSPacket(t, true, 901, false, nativeDNSFrame(t, true, 42), at.Add(time.Millisecond)), func(o TCPObservation) { require.False(t, o.Metadata.CorrelatedQuery) })
	q.Advance(at.Add(time.Second + time.Millisecond))
	require.Zero(t, q.Stats().TCP.ActiveConnections)
	nativeDNSHandshake(t, q, at.Add(time.Second))
	q.ObserveTCP(s, nativeDNSPacket(t, true, 901, false, nativeDNSFrame(t, true, 42), at.Add(time.Second)), func(o TCPObservation) { require.False(t, o.Metadata.CorrelatedQuery) })
	q.Reset()
	require.Zero(t, q.Stats().RetainedBytes)
}
func TestNativeDNSTCPConflictAndResourceRefusal(t *testing.T) {
	q := trackerFixture(t, TrackerConfig{})
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	nativeDNSHandshake(t, q, at)
	frame := nativeDNSFrame(t, false, 42)
	q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, frame[:8], at), nil)
	changed := append([]byte(nil), frame[:8]...)
	changed[4] ^= 1
	q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, changed, at), nil)
	require.Zero(t, q.ObserveTCP(s, nativeDNSPacket(t, false, 109, false, frame[8:], at), nil))
	require.Positive(t, q.Stats().TCP.Discontinuities)
	q.Stop()
	require.Zero(t, q.Stats().RetainedBytes)
	tiny := trackerFixture(t, TrackerConfig{MaxBytes: 1})
	tiny.ObserveTCP(s, nativeDNSPacket(t, false, 100, true, nil, at), nil)
	require.Positive(t, tiny.Stats().TCP.Refused)
	require.LessOrEqual(t, tiny.Stats().RetainedBytes, uint64(1))
	tiny.Stop()
	require.Zero(t, tiny.Stats().RetainedBytes)
}
func TestNativeDNSTCPRejectsMissingGenerationTruncationAndMalformed(t *testing.T) {
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	q := trackerFixture(t, TrackerConfig{})
	require.Zero(t, q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, nativeDNSFrame(t, false, 42), at), nil))
	require.Zero(t, q.Stats().TCP.ActiveConnections)
	p := nativeDNSPacket(t, false, 100, true, nil, at)
	p.Metadata().Truncated = true
	q.ObserveTCP(s, p, nil)
	require.Zero(t, q.Stats().TCP.ActiveConnections)
	nativeDNSHandshake(t, q, at)
	q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, []byte{0, 1, 0}, at), nil)
	require.Positive(t, q.Stats().TCP.Invalid)
	require.False(t, q.ObserveCapturePacket(s, nil, nil))
}

func TestNativeDNSDecoderMultipleQuestionsAndLongCompression(t *testing.T) {
	// Every later question points to the previous question, making a valid
	// backward chain longer than ten hops, followed by an answer to question one.
	wire := make([]byte, 12)
	binary.BigEndian.PutUint16(wire[0:2], 42)
	wire[2] = 0x80
	binary.BigEndian.PutUint16(wire[4:6], 14)
	binary.BigEndian.PutUint16(wire[6:8], 1)
	wire = append(wire, wireQuestion(wireLabels([]byte("native"), []byte("test")), 1, 1)...)
	previous := 12
	for i := 1; i < 14; i++ {
		start := len(wire)
		wire = append(wire, wireQuestion([]byte{0xc0 | byte(previous>>8), byte(previous)}, 1, 1)...)
		previous = start
	}
	wire = append(wire, byte(0xc0|previous>>8), byte(previous), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9)
	require.True(t, ValidateWire(wire))
	m := NewParser().ParseRaw(wire)
	require.Equal(t, "native.test", m.QueryName)
	require.Len(t, m.Answers, 1)
	require.Equal(t, "native.test", m.Answers[0].Name)
	require.Equal(t, "192.0.2.9", m.Answers[0].Data)
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(wire)))
	framed = append(framed, wire...)
	q := trackerFixture(t, TrackerConfig{})
	at := time.Unix(1000, 0)
	nativeDNSHandshake(t, q, at)
	require.Equal(t, 1, q.ObserveTCP(trackerScope(t, "edge", "eth0"), nativeDNSPacket(t, true, 901, false, framed, at), func(o TCPObservation) {
		require.Equal(t, "native.test", o.Metadata.QueryName)
		require.Len(t, o.Metadata.Answers, 1)
		require.Equal(t, "192.0.2.9", o.Metadata.Answers[0].Data)
	}))
}

func TestNativeDNSTCPSharedBudgetPreservesAdmittedSibling(t *testing.T) {
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	other := trackerScope(t, "edge", "eth1")
	query, qm := trackerPacket(t, false, false, 43000, []string{"sibling.test"}, at)
	setup := func(q *QueryTracker) {
		q.ObservePacket(s, query, qm)
		nativeDNSHandshake(t, q, at)
		q.ObserveTCP(other, nativeDNSPacket(t, false, 100, true, nil, at), nil)
	}
	probe := trackerFixture(t, TrackerConfig{})
	setup(probe)
	base := probe.Stats().RetainedBytes
	probe.Stop()
	// Allow both native descriptors and the preexisting UDP entry, but no complete
	// DNS decode workspace. The exact bound is platform-derived, not a performance gate.
	limit := base + 4096
	q := trackerFixture(t, TrackerConfig{MaxBytes: limit})
	setup(q)
	require.Equal(t, 2, q.Stats().TCP.ActiveConnections)
	require.Equal(t, base, q.Stats().RetainedBytes)
	require.Zero(t, q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, nativeDNSFrame(t, false, 42), at), nil))
	require.Positive(t, q.Stats().TCP.Refused)
	require.LessOrEqual(t, q.Stats().RetainedBytes, limit)
	response, rm := trackerPacket(t, true, false, 43000, []string{"sibling.test"}, at.Add(time.Millisecond))
	require.True(t, q.ObservePacket(s, response, rm), "native refusal cannot evict admitted sibling evidence")
	// A queued out-of-order payload also consumes the same ledger, including its
	// retained namespace/context, and cannot overrun a small remaining allowance.
	payload := make([]byte, 8192)
	q.ObserveTCP(other, nativeDNSPacket(t, false, 110, false, payload, at), nil)
	require.LessOrEqual(t, q.Stats().RetainedBytes, limit)
	q.Stop()
	require.Zero(t, q.Stats().RetainedBytes)
}
func TestNativeDNSTCPActiveConnectionLimitAndGapRetirement(t *testing.T) {
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	other := trackerScope(t, "edge", "eth1")
	q := trackerFixture(t, TrackerConfig{MaxPending: 1})
	nativeDNSHandshake(t, q, at)
	q.ObserveTCP(other, nativeDNSPacket(t, false, 100, true, nil, at), nil)
	require.Equal(t, 1, q.Stats().TCP.ActiveConnections)
	require.Positive(t, q.Stats().TCP.Refused)
	// EOF flush may expose a native gap but must not decode across missing bytes.
	frame := nativeDNSFrame(t, false, 42)
	q.ObserveTCP(s, nativeDNSPacket(t, false, 110, false, frame, at), nil)
	require.Zero(t, q.Stats().TCP.Completed)
	q.Stop()
	require.Zero(t, q.Stats().RetainedBytes)
	require.Zero(t, q.Stats().TCP.ActiveConnections)
	require.Zero(t, q.Stats().TCP.Completed)
	require.Positive(t, q.Stats().TCP.Discontinuities)
}

func TestNativeDNSDecoderNonfinalCompressedRData(t *testing.T) {
	wire := wireQuestions(0, wireQuestion(wireLabels([]byte("native"), []byte("test")), 1, 1))
	wire[2] |= 0x80
	binary.BigEndian.PutUint16(wire[6:8], 2)
	// First CNAME points back to the question; a following answer means its RDATA
	// is not at the end of the payload. Offset reconstruction from suffix length
	// would read unrelated address bytes instead of this pointer.
	wire = append(wire, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12)
	wire = append(wire, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9)
	require.True(t, ValidateWire(wire))
	m := NewParser().ParseRaw(wire)
	require.Len(t, m.Answers, 2)
	require.Equal(t, "native.test", m.Answers[0].Data)
	require.Equal(t, "192.0.2.9", m.Answers[1].Data)
}
func TestNativeDNSTCPNewSYNInvalidatesPriorGeneration(t *testing.T) {
	q := trackerFixture(t, TrackerConfig{})
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	nativeDNSHandshake(t, q, at)
	var oldGeneration uint64
	q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, nativeDNSFrame(t, false, 42), at), func(o TCPObservation) { oldGeneration = o.Generation })
	require.NotZero(t, oldGeneration)
	q.ObserveTCP(s, nativeDNSPacket(t, false, 500, true, nil, at.Add(time.Millisecond)), nil)
	q.ObserveTCP(s, nativeDNSPacket(t, true, 1900, true, nil, at.Add(time.Millisecond)), nil)
	require.Equal(t, 1, q.Stats().TCP.ActiveConnections)
	require.Equal(t, 1, q.ObserveTCP(s, nativeDNSPacket(t, true, 1901, false, nativeDNSFrame(t, true, 42), at.Add(2*time.Millisecond)), func(o TCPObservation) {
		require.NotEqual(t, oldGeneration, o.Generation)
		require.False(t, o.Metadata.CorrelatedQuery)
	}))
}

func TestNativeDNSTCPProjectionCannotBorrowDifferentQuestionCount(t *testing.T) {
	q := trackerFixture(t, TrackerConfig{})
	at := time.Unix(1000, 0)
	s := trackerScope(t, "edge", "eth0")
	nativeDNSHandshake(t, q, at)
	q.ObserveTCP(s, nativeDNSPacket(t, false, 101, false, nativeDNSFrame(t, false, 42), at), nil)
	response := nativeDNSPacket(t, true, 901, false, nativeDNSFrame(t, true, 42), at.Add(time.Millisecond))
	projection := NewParser().Parse(response)
	projection.QuestionCount++
	require.False(t, q.ObserveCapturePacket(s, response, projection))
	require.False(t, projection.CorrelatedQuery)
	require.Zero(t, projection.QueryResponseTimeMs)
	require.Equal(t, uint64(1), q.Stats().Correlation.Correlated, "the validated native observation remains independently correct")
}
