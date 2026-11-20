//go:build tap || all

package voip

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func sipAdmissionTCP(sourcePort layers.TCPPort, reverse bool) *layers.TCP {
	tcp := &layers.TCP{SrcPort: sourcePort, DstPort: 5060, Seq: 100, SYN: true}
	if reverse {
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		tcp.Seq, tcp.Ack, tcp.ACK = 900, 101, true
	}
	tcp.SetInternalPortsForTesting()
	return tcp
}

func TestTCPSIPQuotaRefusesNativeEntriesAndRetriesAfterRelease(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxStreams = 1
	factory := NewSipStreamFactoryWithConfig(t.Context(), &directionMessageHandler{}, *cfg, nil).(*sipStreamFactory)
	assembler := capture.NewTCPAssembler(factory)
	t.Cleanup(func() {
		assembler.FlushAll()
		require.NoError(t, factory.Shutdown())
	})
	network := testNetFlow(t, "10.0.0.1", "10.0.0.2")
	at := time.Unix(100, 0)
	assembler.Assemble(network, sipAdmissionTCP(51000, false), at)
	assembler.Assemble(network.Reverse(), sipAdmissionTCP(51000, true), at)
	require.EqualValues(t, 1, factory.GetActiveGoroutines(), "both directions share one admission")
	before := GetTCPStreamMetrics().DroppedStreams
	for port := layers.TCPPort(51001); port < 51033; port++ {
		assembler.Assemble(network, sipAdmissionTCP(port, false), at)
	}
	for range 2 {
		assembler.Assemble(network, sipAdmissionTCP(51001, false), at)
	}
	require.EqualValues(t, 34, GetTCPStreamMetrics().DroppedStreams-before, "retries count as admission attempts")
	require.EqualValues(t, 1, factory.GetActiveGoroutines())
	require.Equal(t, 1, assembler.FlushAll(), "only the admitted connection may occupy the native pool")
	waitFor(t, func() bool { return factory.GetActiveGoroutines() == 0 }, "both admitted SIP workers release the slot")
	// The exact SYN previously refused must be reconsidered, not attached to a
	// discard tombstone or forced to use a new sequence number.
	assembler.Assemble(network, sipAdmissionTCP(51001, false), at)
	require.EqualValues(t, 1, factory.GetActiveGoroutines())
	require.Equal(t, 1, assembler.FlushAll())
	waitFor(t, func() bool { return factory.GetActiveGoroutines() == 0 }, "retried SIP connection releases the slot")
	require.NoError(t, factory.Shutdown())
	require.Nil(t, factory.New(network, sipAdmissionTCP(51002, false).TransportFlow(), &layers.TCP{}, nil), "a closed factory must refuse without a pool entry")
}

// Count the actual streams exposed to the native pools, independently of the
// SIP worker counter. A non-nil discard stream would be counted and fail the
// assertions even though it never starts a SIP parser worker.
type countingSIPAdmissionFactory struct {
	factory *sipStreamFactory
	mu      sync.Mutex
	created int
	closed  int
}

func (f *countingSIPAdmissionFactory) New(network, ports gopacket.Flow, tcp *layers.TCP, context reassembly.AssemblerContext) reassembly.Stream {
	stream := f.factory.New(network, ports, tcp, context)
	if stream == nil {
		return nil
	}
	f.mu.Lock()
	f.created++
	f.mu.Unlock()
	return &countingSIPAdmissionStream{Stream: stream, factory: f}
}
func (f *countingSIPAdmissionFactory) Shutdown() error { return f.factory.Shutdown() }
func (f *countingSIPAdmissionFactory) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.created, f.closed
}

type countingSIPAdmissionStream struct {
	reassembly.Stream
	factory *countingSIPAdmissionFactory
}

type sipAdmissionClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *sipAdmissionClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *sipAdmissionClock) advance(duration time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(duration)
	c.mu.Unlock()
}
func (*sipAdmissionClock) NewTicker(time.Duration) pipeline.Ticker {
	return sipAdmissionTicker(make(chan time.Time))
}

type sipAdmissionTicker <-chan time.Time

func (t sipAdmissionTicker) C() <-chan time.Time { return t }
func (sipAdmissionTicker) Stop()                 {}

func (s *countingSIPAdmissionStream) ReassemblyComplete(context reassembly.AssemblerContext) bool {
	closed := s.Stream.ReassemblyComplete(context)
	s.factory.mu.Lock()
	s.factory.closed++
	s.factory.mu.Unlock()
	return closed
}

func TestTCPSIPQuotaRefusalAcrossShardedPipeline(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxStreams = 1
	factory := NewSipStreamFactoryWithConfig(t.Context(), &directionMessageHandler{}, *cfg, nil).(*sipStreamFactory)
	counting := &countingSIPAdmissionFactory{factory: factory}
	at := time.Unix(200, 0)
	clock := &sipAdmissionClock{now: at}
	engine := pipeline.NewReassemblyEngine(counting, pipeline.ReassemblyConfig{ShardCount: 4, Clock: clock})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	network := testNetFlow(t, "10.0.0.1", "10.0.0.2")
	require.NoError(t, engine.AssembleTCP(network, sipAdmissionTCP(52000, false), at))
	require.NoError(t, engine.AssembleTCP(network.Reverse(), sipAdmissionTCP(52000, true), at))
	shards := map[int]bool{}
	for port := layers.TCPPort(52001); port < 52065; port++ {
		tcp := sipAdmissionTCP(port, false)
		shards[pipeline.FlowShard(network, tcp.TransportFlow(), engine.ShardCount())] = true
		require.NoError(t, engine.AssembleTCP(network, tcp, at))
	}
	require.Len(t, shards, 4, "fixture must exercise every native shard")
	created, closed := counting.counts()
	require.Equal(t, 1, created, "refused tuples must not expose discard entries to any native pool")
	require.Zero(t, closed, "pressure must not close the admitted connection")
	require.EqualValues(t, 1, factory.GetActiveGoroutines())
	require.NoError(t, engine.FlushOlderThan(at.Add(time.Hour)))
	waitFor(t, func() bool { return factory.GetActiveGoroutines() == 0 }, "sharded drain releases both workers")
	created, closed = counting.counts()
	require.Equal(t, 1, created)
	require.Equal(t, 1, closed)
	clock.advance(time.Hour)
	require.NoError(t, engine.AssembleTCP(network, sipAdmissionTCP(52001, false), at.Add(time.Hour)))
	created, closed = counting.counts()
	require.Equal(t, 2, created, "a formerly refused tuple must be admitted when capacity returns")
	require.Equal(t, 1, closed)
	require.NoError(t, engine.Close())
	created, closed = counting.counts()
	require.Equal(t, 2, created)
	require.Equal(t, created, closed)
	require.Zero(t, factory.GetActiveGoroutines())
}
