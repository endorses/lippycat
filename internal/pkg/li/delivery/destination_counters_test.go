//go:build li

package delivery

import (
	"crypto/tls"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/x2x3"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func destinationCountersFixture(t *testing.T) (*Manager, *destinationState, uuid.UUID) {
	t.Helper()
	did := uuid.New()
	m, state := testKeepaliveManager(did)
	m.config.X3KeepaliveEnabled = true
	m.config.X2KeepaliveTimeP1, m.config.X3KeepaliveTimeP1 = time.Hour, time.Hour
	m.config.DialTimeout = time.Second
	m.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} // Isolated test endpoint.
	state.stats = newDestinationStats(m.config)
	state.backoff = time.Hour
	t.Cleanup(m.Stop)
	return m, state, did
}

// These associations never perform TLS I/O. They exercise real registration,
// membership, invalidation and retirement over owned, closable transports.
func destinationCountersAssociation(t *testing.T) *tls.Conn {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() { require.NoError(t, local.Close()); require.NoError(t, peer.Close()) })
	return tls.Client(local, &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true})
}

func TestDestinationCountersActualConnectionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field func(*DestinationStats) *uint64
	}{
		{"attempts", func(s *DestinationStats) *uint64 { return &s.ConnectAttempts }},
		{"failures", func(s *DestinationStats) *uint64 { return &s.ConnectFailures }},
		{"disconnects", func(s *DestinationStats) *uint64 { return &s.Disconnects }},
		{"bytes", func(s *DestinationStats) *uint64 { return &s.BytesSent }},
		{"pdus", func(s *DestinationStats) *uint64 { return &s.PDUsSent }},
		{"write errors", func(s *DestinationStats) *uint64 { return &s.WriteErrors }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, state, did := destinationCountersFixture(t)
			state.mu.Lock()
			*tc.field(&state.stats) = math.MaxUint64 - 1
			state.addConnectionCounterLocked(tc.field(&state.stats), 0)
			before := state.stats
			state.mu.Unlock()
			for n := 1; n <= 2; n++ {
				switch tc.name {
				case "attempts", "failures":
					atomic.StoreInt32(&state.state, connStateDisconnected)
					m.wg.Add(1)
					m.connectDestination(did) // The fixture's loopback port1 refuses the actual dial.
				case "disconnects":
					conn := destinationCountersAssociation(t)
					m.registerConnection(state, conn, PDUTypeX2)
					m.invalidateConnection(did, conn, false)
				case "bytes", "pdus":
					m.RecordBytesSent(did, 1)
				case "write errors":
					m.RecordWriteError(did)
				}
				snapshot, err := m.Stats(did)
				require.NoError(t, err)
				require.Equal(t, uint64(math.MaxUint64), *tc.field(&snapshot))
				require.Equal(t, n == 2, snapshot.CountersSaturated)
				require.Equal(t, before.CounterEpoch, snapshot.CounterEpoch)
				require.False(t, snapshot.X2Keepalive.CountersSaturated)
				require.False(t, snapshot.X3Keepalive.CountersSaturated)
				state.mu.Lock()
				state.addConnectionCounterLocked(tc.field(&state.stats), 0)
				state.mu.Unlock()
				require.Equal(t, n == 2, m.AllStats()[did].CountersSaturated)
			}
		})
	}
}

func TestDestinationCountersActualConnectSuccessBoundary(t *testing.T) {
	m, state, did := destinationCountersFixture(t)
	cert, key := generateTestCert(t)
	listener, port := startTestTLSServer(t, cert, key)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	state.dest.Port = port
	state.stats.ConnectSuccesses = math.MaxUint64 - 1
	for n := 1; n <= 2; n++ {
		atomic.StoreInt32(&state.state, connStateDisconnected)
		m.wg.Add(1)
		m.connectDestination(did)
		snapshot, err := m.Stats(did)
		require.NoError(t, err)
		require.Equal(t, uint64(math.MaxUint64), snapshot.ConnectSuccesses)
		require.Equal(t, n == 2, snapshot.CountersSaturated)
		require.True(t, m.IsConnected(did))
		require.EqualValues(t, 1, snapshot.X2Connections)
		state.mu.RLock()
		var conn *tls.Conn
		for c := range state.connections {
			conn = c
		}
		state.mu.RUnlock()
		require.NotNil(t, conn)
		m.invalidateConnection(did, conn, false)
	}
	state.mu.Lock()
	state.addConnectionCounterLocked(&state.stats.ConnectSuccesses, 0)
	state.mu.Unlock()
	require.True(t, m.AllStats()[did].CountersSaturated)
}

func TestDestinationCountersActualKeepaliveBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field func(*InterfaceKeepaliveStats) *uint64
	}{
		{"acknowledged", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Acknowledged }},
		{"timeouts", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Timeouts }},
		{"disconnected", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Disconnected }},
		{"reconnected", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Reconnected }},
		{"inbound", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Inbound }},
		{"inbound acknowledged", func(s *InterfaceKeepaliveStats) *uint64 { return &s.InboundACKed }},
		{"unexpected", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Unexpected }},
		{"malformed", func(s *InterfaceKeepaliveStats) *uint64 { return &s.Malformed }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, state, did := destinationCountersFixture(t)
			conn := destinationCountersAssociation(t)
			var peer *tls.Conn
			if tc.name == "inbound acknowledged" {
				conn, peer = tlsPipe(t)
				t.Cleanup(func() { require.NoError(t, peer.NetConn().Close()); require.NoError(t, conn.NetConn().Close()) })
				m.config.X2AcknowledgeInboundKeepalive = true
			}
			m.registerConnection(state, conn, PDUTypeX2)
			state.mu.Lock()
			*tc.field(&state.stats.X2Keepalive) = math.MaxUint64 - 1
			epoch := state.stats.X2Keepalive.CounterEpoch
			state.mu.Unlock()
			for n := uint32(1); n <= 2; n++ {
				value, ok := m.connectionRuntime.Load(conn)
				if !ok {
					conn = destinationCountersAssociation(t)
					m.registerConnection(state, conn, PDUTypeX2)
					value, ok = m.connectionRuntime.Load(conn)
				}
				require.True(t, ok)
				runtime := value.(*connectionRuntime)
				switch tc.name {
				case "acknowledged":
					runtime.mu.Lock()
					runtime.keepalive.outstanding[n] = time.Now()
					runtime.mu.Unlock()
					m.handleInboundPDU(did, conn, x2x3.NewKeepaliveAckPDU(n))
					runtime.mu.Lock()
					require.Empty(t, runtime.keepalive.outstanding)
					require.False(t, runtime.keepalive.lastACK.IsZero())
					runtime.mu.Unlock()
				case "timeouts":
					runtime.keepalive.timeP1, runtime.keepalive.timeP2 = time.Nanosecond, time.Nanosecond
					runtime.keepalive.outstanding[n] = time.Now().Add(-time.Second)
					m.wg.Add(1)
					m.keepaliveLoop(did, conn) // The real timer finds an overdue exact outstanding probe.
					require.False(t, m.IsConnected(did))
				case "disconnected":
					m.invalidateConnection(did, conn, false)
				case "reconnected":
					m.invalidateConnection(did, conn, false)
					m.recordInterfaceReconnect(did, PDUTypeX2)
				case "inbound":
					m.handleInboundPDU(did, conn, x2x3.NewKeepalivePDUWithSequence(n))
				case "inbound acknowledged":
					result := make(chan error, 1)
					go func() {
						pdu, err := x2x3.ReadPDU(peer)
						if err == nil && pdu.Header.Type != x2x3.PDUTypeKeepaliveAck {
							err = ErrNotConnected
						}
						result <- err
					}()
					m.handleInboundPDU(did, conn, x2x3.NewKeepalivePDUWithSequence(n))
					require.NoError(t, <-result)
				case "unexpected":
					m.handleInboundPDU(did, conn, x2x3.NewKeepaliveAckPDU(n))
				case "malformed":
					pdu := x2x3.NewKeepaliveAckPDU(n)
					pdu.AddAttribute((&x2x3.TLVEncoder{}).EncodeUint32(x2x3.AttrSequenceNumber, n))
					m.handleInboundPDU(did, conn, pdu)
				}
				snapshot := m.AllStats()[did]
				require.Equal(t, uint64(math.MaxUint64), *tc.field(&snapshot.X2Keepalive))
				require.Equal(t, n == 2, snapshot.X2Keepalive.CountersSaturated)
				require.Equal(t, epoch, snapshot.X2Keepalive.CounterEpoch)
				require.False(t, snapshot.CountersSaturated)
				require.False(t, snapshot.X3Keepalive.CountersSaturated)
				state.mu.Lock()
				state.stats.X2Keepalive.addCounter(tc.field(&state.stats.X2Keepalive), 0)
				state.mu.Unlock()
				require.Equal(t, n == 2, m.AllStats()[did].X2Keepalive.CountersSaturated)
			}
		})
	}
}

func TestDestinationCountersActualKeepaliveSentBoundary(t *testing.T) {
	m, state, did := destinationCountersFixture(t)
	m.config.X2KeepaliveTimeP1, m.config.X2KeepaliveTimeP2 = time.Nanosecond, time.Hour
	conn, peer := tlsPipe(t)
	t.Cleanup(func() { require.NoError(t, peer.NetConn().Close()); require.NoError(t, conn.NetConn().Close()) })
	m.registerConnection(state, conn, PDUTypeX2)
	state.stats.X2Keepalive.Sent = math.MaxUint64 - 1
	m.wg.Add(1)
	go m.keepaliveLoop(did, conn)
	for n := 1; n <= 2; n++ {
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(time.Second)))
		pdu, err := x2x3.ReadPDU(peer)
		require.NoError(t, err)
		seq, err := pdu.KeepaliveSequence()
		require.NoError(t, err)
		snapshot := m.AllStats()[did]
		require.Equal(t, uint64(math.MaxUint64), snapshot.X2Keepalive.Sent)
		require.Equal(t, n == 2, snapshot.X2Keepalive.CountersSaturated)
		if n == 1 {
			m.handleInboundPDU(did, conn, x2x3.NewKeepaliveAckPDU(seq))
		}
	}
	// Leave the second probe outstanding: saturated observations must not
	// manufacture an ACK or unblock a further probe before the real response.
	raw, _ := m.connectionRuntime.Load(conn)
	runtime := raw.(*connectionRuntime)
	runtime.mu.Lock()
	require.Len(t, runtime.keepalive.outstanding, 1)
	require.Equal(t, uint32(2), runtime.keepalive.next)
	runtime.mu.Unlock()
}

func TestDestinationCountersReconnectPairingIndependentOfPublishedCaps(t *testing.T) {
	m, state, did := destinationCountersFixture(t)
	state.stats.X2Keepalive.Disconnected, state.stats.X2Keepalive.Reconnected = math.MaxUint64, math.MaxUint64
	m.recordInterfaceReconnect(did, PDUTypeX2)
	require.False(t, m.AllStats()[did].X2Keepalive.CountersSaturated, "an unpaired association is still initial")
	for range 3 {
		conn := destinationCountersAssociation(t)
		m.registerConnection(state, conn, PDUTypeX2)
		m.invalidateConnection(did, conn, false)
		require.EqualValues(t, 1, state.x2PendingReconnects)
		m.recordInterfaceReconnect(did, PDUTypeX2)
		require.Zero(t, state.x2PendingReconnects)
		snapshot := m.AllStats()[did]
		require.Equal(t, uint64(math.MaxUint64), snapshot.X2Keepalive.Disconnected)
		require.Equal(t, uint64(math.MaxUint64), snapshot.X2Keepalive.Reconnected)
		require.True(t, snapshot.X2Keepalive.CountersSaturated)
	}
	before := m.AllStats()[did]
	m.recordInterfaceReconnect(did, PDUTypeX2)
	require.Equal(t, before, m.AllStats()[did])
	require.Zero(t, state.x3PendingReconnects)
}

func TestDestinationCountersReconnectDebtCapsWithoutFalseAbsence(t *testing.T) {
	m, state, did := destinationCountersFixture(t)
	state.x2PendingReconnects = math.MaxUint64 - 1
	for n := 1; n <= 2; n++ {
		conn := destinationCountersAssociation(t)
		m.registerConnection(state, conn, PDUTypeX2)
		m.invalidateConnection(did, conn, false)
		require.Equal(t, uint64(math.MaxUint64), state.x2PendingReconnects)
		require.Equal(t, n == 2, m.AllStats()[did].X2Keepalive.CountersSaturated)
	}
	m.recordInterfaceReconnect(did, PDUTypeX2)
	require.Equal(t, uint64(math.MaxUint64-1), state.x2PendingReconnects)
	require.EqualValues(t, 1, m.AllStats()[did].X2Keepalive.Reconnected)
	require.False(t, m.AllStats()[did].CountersSaturated)
	require.False(t, m.AllStats()[did].X3Keepalive.CountersSaturated)
}

func TestDestinationCountersInterfaceIsolationAndTLSReplacement(t *testing.T) {
	m, state, did := destinationCountersFixture(t)
	initial := m.AllStats()[did]
	for _, iface := range []PDUType{PDUTypeX2, PDUTypeX3} {
		conn := destinationCountersAssociation(t)
		m.registerConnection(state, conn, iface)
		value, ok := m.connectionRuntime.Load(conn)
		require.True(t, ok)
		runtime := value.(*connectionRuntime)
		runtime.keepalive.next = math.MaxUint32
		runtime.keepalive.outstanding[7] = time.Now()
		state.mu.Lock()
		stats, _ := state.interfaceCountersLocked(iface)
		stats.Malformed = math.MaxUint64 - 1
		epoch := stats.CounterEpoch
		state.mu.Unlock()
		for n := 1; n <= 2; n++ {
			pdu := x2x3.NewKeepaliveAckPDU(7)
			pdu.AddAttribute((&x2x3.TLVEncoder{}).EncodeUint32(x2x3.AttrSequenceNumber, 7))
			m.handleInboundPDU(did, conn, pdu)
			snapshot := m.AllStats()[did]
			got := snapshot.X2Keepalive
			if iface == PDUTypeX3 {
				got = snapshot.X3Keepalive
			}
			require.Equal(t, uint64(math.MaxUint64), got.Malformed)
			require.Equal(t, n == 2, got.CountersSaturated)
			require.Equal(t, epoch, got.CounterEpoch)
			require.False(t, snapshot.CountersSaturated)
			if iface == PDUTypeX2 {
				require.False(t, snapshot.X3Keepalive.CountersSaturated)
			}
		}
		// Malformed ACKs never consume sequence authority, even when the
		// separate cumulative diagnostics are capped.
		require.Contains(t, runtime.keepalive.outstanding, uint32(7))
		require.True(t, runtime.keepalive.lastACK.IsZero())
		require.Equal(t, uint32(math.MaxUint32), runtime.keepalive.next)
		m.registerConnection(state, destinationCountersAssociation(t), iface)
		state.mu.RLock()
		stats, _ = state.interfaceCountersLocked(iface)
		require.Equal(t, epoch, stats.CounterEpoch)
		require.True(t, stats.CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), stats.Malformed)
		state.mu.RUnlock()
	}
	after := m.AllStats()[did]
	require.Equal(t, initial.CounterEpoch, after.CounterEpoch)
	require.Equal(t, initial.X2Keepalive.CounterEpoch, after.X2Keepalive.CounterEpoch)
	require.Equal(t, initial.X3Keepalive.CounterEpoch, after.X3Keepalive.CounterEpoch)
	require.EqualValues(t, 2, after.X2Connections)
	require.EqualValues(t, 2, after.X3Connections)
}

func TestDestinationCountersOwnersSurviveUpdateAndReplaceOnReadd(t *testing.T) {
	config := testConfigWithCertsDest(t)
	config.InitialBackoff, config.MaxBackoff = time.Hour, time.Hour
	m, err := NewManager(config)
	require.NoError(t, err)
	t.Cleanup(m.Stop)
	did := uuid.New()
	dest := &li.Destination{DID: did, Address: "127.0.0.1", Port: 1}
	require.NoError(t, m.AddDestination(dest))
	before := m.AllStats()[did]
	require.NotEmpty(t, before.CounterEpoch)
	require.NotEmpty(t, before.X2Keepalive.CounterEpoch)
	require.NotEmpty(t, before.X3Keepalive.CounterEpoch)
	require.NotEqual(t, before.CounterEpoch, before.X2Keepalive.CounterEpoch)
	require.NotEqual(t, before.X2Keepalive.CounterEpoch, before.X3Keepalive.CounterEpoch)
	m.RecordBytesSent(did, 5)
	dest.Port = 2
	require.NoError(t, m.UpdateDestination(dest))
	after := m.AllStats()[did]
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Equal(t, before.X2Keepalive.CounterEpoch, after.X2Keepalive.CounterEpoch)
	require.Equal(t, before.X3Keepalive.CounterEpoch, after.X3Keepalive.CounterEpoch)
	require.EqualValues(t, 5, after.BytesSent)
	require.NoError(t, m.RemoveDestination(did))
	require.NoError(t, m.AddDestination(dest))
	replacement := m.AllStats()[did]
	require.NotEqual(t, before.CounterEpoch, replacement.CounterEpoch)
	require.NotEqual(t, before.X2Keepalive.CounterEpoch, replacement.X2Keepalive.CounterEpoch)
	require.NotEqual(t, before.X3Keepalive.CounterEpoch, replacement.X3Keepalive.CounterEpoch)
	require.Zero(t, replacement.BytesSent)
	require.EqualValues(t, 5, after.BytesSent, "detached old snapshot cannot reset with its replacement")
}

func TestDestinationCountersPassiveSnapshotsAndBackoffControl(t *testing.T) {
	did := uuid.New()
	literal, _ := testKeepaliveManager(did)
	t.Cleanup(literal.Stop)
	snapshot, err := literal.Stats(did)
	require.NoError(t, err)
	require.Empty(t, snapshot.CounterEpoch)
	require.Empty(t, snapshot.X2Keepalive.CounterEpoch)
	require.Empty(t, snapshot.X3Keepalive.CounterEpoch)
	m, state, did := destinationCountersFixture(t)
	m.config.SuccessfulWritesBeforeBackoffReset = 2
	state.stats.BytesSent, state.stats.PDUsSent = math.MaxUint64, math.MaxUint64
	state.backoff = 2 * time.Hour
	m.RecordBytesSent(did, 1)
	require.EqualValues(t, 1, state.successfulWrites)
	require.Equal(t, 2*time.Hour, state.backoff)
	m.RecordBytesSent(did, 1)
	require.Zero(t, state.successfulWrites)
	require.Equal(t, m.config.InitialBackoff, state.backoff)
	before := state.stats
	const workers, iterations = 4, 100
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range iterations {
				m.RecordWriteError(did)
				copy := m.AllStats()[did]
				if copy.BytesSent != math.MaxUint64 || !copy.CountersSaturated {
					t.Error("count/marker snapshot lost saturation")
				}
				copy.CounterEpoch, copy.X2Keepalive.CounterEpoch = "changed", "changed"
			}
		})
	}
	wg.Wait()
	after := m.AllStats()[did]
	require.EqualValues(t, workers*iterations, after.WriteErrors)
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Equal(t, before.X2Keepalive.CounterEpoch, after.X2Keepalive.CounterEpoch)
	require.False(t, after.X2Keepalive.CountersSaturated)
	require.False(t, after.X3Keepalive.CountersSaturated)
	require.Zero(t, after.X2Connections)
	require.Zero(t, after.X3Connections)
}
