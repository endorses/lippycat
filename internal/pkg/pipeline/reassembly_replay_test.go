package pipeline

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type replayGenerationFactory struct {
	testReassemblyFactory
	mu      sync.Mutex
	streams []*replayGenerationStream
}

type replayGenerationStream struct {
	factory  *replayGenerationFactory
	data     []byte
	complete bool
}

func (f *replayGenerationFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, reassembly.AssemblerContext) reassembly.Stream {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &replayGenerationStream{factory: f}
	f.streams = append(f.streams, s)
	return s
}
func (*replayGenerationStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	*start = true
	return true
}
func (s *replayGenerationStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	n, _ := sg.Lengths()
	s.factory.mu.Lock()
	defer s.factory.mu.Unlock()
	s.data = append(s.data, sg.Fetch(n)...)
}
func (s *replayGenerationStream) ReassemblyComplete(reassembly.AssemblerContext) bool {
	s.factory.mu.Lock()
	defer s.factory.mu.Unlock()
	s.complete = true
	s.factory.completed.Add(1)
	return true
}

func replayDataEnvelope(t *testing.T, at time.Time, seq uint32, syn bool, payload string) *PacketEnvelope {
	t.Helper()
	env := serializedTCPEnvelope(t, at, 1, SourcePCAPReplay)
	packet := gopacket.NewPacket(env.Data, layers.LayerTypeEthernet, gopacket.Default)
	eth := packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	tcp := packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
	tcp.Seq, tcp.SYN = seq, syn
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
	env.Data = buf.Bytes()
	return env
}

func TestReassemblyReplayExpiresBeforeSameTupleContinuation(t *testing.T) {
	for _, at := range []time.Time{time.Unix(100, 0), {}, time.Date(-10, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			factory := &replayGenerationFactory{}
			engine := NewReassemblyEngine(factory, ReassemblyConfig{IdleTimeout: time.Minute})
			t.Cleanup(func() { require.NoError(t, engine.Close()) })
			require.NoError(t, engine.Assemble(replayDataEnvelope(t, at, 1, true, "old")))
			require.NoError(t, engine.Assemble(replayDataEnvelope(t, at.Add(time.Minute-time.Nanosecond), 5, false, "before")))
			require.Zero(t, factory.completed.Load())
			// Exact idle deadline is relative to the last accepted packet.
			deadline := at.Add(2*time.Minute - time.Nanosecond)
			require.NoError(t, engine.Assemble(replayDataEnvelope(t, deadline, 11, false, "late")))
			require.Equal(t, int32(1), factory.completed.Load(), "retire before processing the late continuation")
			require.Len(t, factory.streams, 2)
			require.Equal(t, "oldbefore", string(factory.streams[0].data))
			require.True(t, factory.streams[0].complete)
			require.Equal(t, "late", string(factory.streams[1].data))
			// A backward original timestamp cannot roll the expiry clock back.
			require.NoError(t, engine.Assemble(replayDataEnvelope(t, at.Add(-time.Hour), 15, false, "back")))
			require.Equal(t, deadline, engine.latestCaptureTime)
			require.NoError(t, engine.Assemble(replayDataEnvelope(t, deadline.Add(time.Minute), 19, false, "next")))
			require.Equal(t, int32(2), factory.completed.Load())
		})
	}
}

func TestReassemblyReplayWallWaitAndRunCancellationDoNotAgeCapture(t *testing.T) {
	clock := &manualClock{now: time.Unix(1<<40, 0)}
	factory := &replayGenerationFactory{}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{Clock: clock, IdleTimeout: time.Minute})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()
	require.Eventually(t, func() bool { return clock.Ticker() != nil }, time.Second, time.Millisecond)
	require.NoError(t, engine.Assemble(replayDataEnvelope(t, time.Time{}, 1, true, "accepted")))
	// Exercise the same maintenance path as a ticker without relying on a sleep.
	engine.flushOlder()
	require.Zero(t, factory.completed.Load())
	cancel()
	require.NoError(t, <-done)
	require.Zero(t, factory.completed.Load(), "maintenance cancellation does not discard accepted work")
	require.NoError(t, engine.Close())
	require.Equal(t, int32(1), factory.completed.Load(), "explicit EOF/Close finalizes the accepted stream")
	require.Equal(t, "accepted", string(factory.streams[0].data))
	require.NoError(t, engine.Close())
	require.Equal(t, int32(1), factory.shutdowns.Load())
}

func TestReassemblyReplayGapFillCannotJoinExpiredQueuedGeneration(t *testing.T) {
	factory := &replayGenerationFactory{}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{IdleTimeout: time.Minute})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	at := time.Unix(100, 0)
	require.NoError(t, engine.Assemble(replayDataEnvelope(t, at, 1, true, "old")))
	require.NoError(t, engine.Assemble(replayDataEnvelope(t, at.Add(time.Second), 10, false, "queued")))
	require.Equal(t, "old", string(factory.streams[0].data), "gap retains queued bytes")
	require.NoError(t, engine.Assemble(replayDataEnvelope(t, at.Add(time.Minute+time.Second), 5, false, "fill")))
	require.Len(t, factory.streams, 2)
	require.True(t, factory.streams[0].complete)
	require.Equal(t, "oldqueued", string(factory.streams[0].data), "expiry owns the old queued tail")
	require.Equal(t, "fill", string(factory.streams[1].data), "late gap fill belongs to a separate generation")
}
