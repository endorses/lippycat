package pipeline

import (
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestReassemblyLiveExpiresBeforeSameTupleContinuation(t *testing.T) {
	for _, route := range []string{"nil-context", "context", "tcp"} {
		t.Run(route, func(t *testing.T) {
			clock := &manualClock{now: time.Unix(100, 0)}
			factory := &replayGenerationFactory{}
			engine := NewReassemblyEngine(factory, ReassemblyConfig{Clock: clock, IdleTimeout: time.Minute})
			t.Cleanup(func() { require.NoError(t, engine.Close()) })
			feed := func(physical time.Time, seq uint32, syn bool, payload string) {
				env := replayDataEnvelope(t, physical, seq, syn, payload)
				env.Source.Kind = SourceLiveCapture
				switch route {
				case "nil-context":
					require.NoError(t, engine.Assemble(env))
				case "context":
					require.NoError(t, engine.AssembleWithContext(env, provenanceAssemblyContext{info: gopacket.CaptureInfo{Timestamp: physical}}))
				case "tcp":
					packet := env.Packet()
					require.NoError(t, engine.AssembleTCP(packet.NetworkLayer().NetworkFlow(), packet.TransportLayer().(*layers.TCP), physical))
				}
			}
			feed(time.Unix(5000, 0), 1, true, "old")
			clock.now = clock.now.Add(time.Minute - time.Nanosecond)
			feed(time.Unix(1, 0), 5, false, "before")
			require.Zero(t, factory.completed.Load(), "backward physical time does not replace the live idle clock")
			clock.now = clock.now.Add(time.Minute)
			feed(time.Unix(2, 0), 11, false, "late")
			require.EqualValues(t, 1, factory.completed.Load(), "inclusive idle expiry precedes same-tuple refresh without a ticker")
			require.Len(t, factory.streams, 2)
			require.Equal(t, "oldbefore", string(factory.streams[0].data))
			require.Equal(t, "late", string(factory.streams[1].data))
		})
	}
}

func TestReassemblyLiveGapFillCannotJoinExpiredQueuedGeneration(t *testing.T) {
	clock := &manualClock{now: time.Unix(100, 0)}
	factory := &replayGenerationFactory{}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{Clock: clock, IdleTimeout: time.Minute})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	feed := func(at time.Time, seq uint32, syn bool, payload string) {
		env := replayDataEnvelope(t, at, seq, syn, payload)
		env.Source.Kind = SourceLiveCapture
		require.NoError(t, engine.Assemble(env))
	}
	feed(time.Unix(5000, 0), 1, true, "old")
	clock.now = clock.now.Add(time.Second)
	feed(time.Unix(5001, 0), 10, false, "queued")
	require.Equal(t, "old", string(factory.streams[0].data))
	clock.now = clock.now.Add(time.Minute)
	feed(time.Unix(2, 0), 5, false, "fill")
	require.Len(t, factory.streams, 2)
	require.Equal(t, "oldqueued", string(factory.streams[0].data))
	require.True(t, factory.streams[0].complete)
	require.Equal(t, "fill", string(factory.streams[1].data))
}

func TestReassemblyLiveObservationLeavesCallbackCaptureInfoUnchanged(t *testing.T) {
	clock := &manualClock{now: time.Unix(100, 0)}
	factory := &provenanceFactory{received: make(map[string]gopacket.CaptureInfo)}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{Clock: clock, IdleTimeout: time.Minute})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	for _, part := range []struct {
		seq      uint32
		syn      bool
		payload  string
		physical time.Time
		id       string
	}{
		{1, true, "first", time.Unix(5000, 0), "first-context"},
		{20, false, "queued", time.Unix(2, 0), "queued-context"},
	} {
		env := replayDataEnvelope(t, part.physical, part.seq, part.syn, part.payload)
		env.Source.Kind = SourceLiveCapture
		ac := provenanceAssemblyContext{info: gopacket.CaptureInfo{Timestamp: part.physical, CaptureLength: 123, Length: 124, InterfaceIndex: 7, AncillaryData: []any{part.id}}}
		require.NoError(t, engine.AssembleWithContext(env, ac))
		clock.now = clock.now.Add(time.Second)
	}
	require.NoError(t, engine.Close())
	for payload, physical := range map[string]time.Time{"first": time.Unix(5000, 0), "queued": time.Unix(2, 0)} {
		got, ok := factory.received[payload]
		require.True(t, ok)
		require.Equal(t, physical, got.Timestamp)
		require.Equal(t, 123, got.CaptureLength)
		require.Equal(t, 124, got.Length)
		require.Equal(t, 7, got.InterfaceIndex)
		require.Equal(t, []any{payload + "-context"}, got.AncillaryData)
	}
}

func TestReassemblyLivePeriodicAndAdmissionShareObservationFrontier(t *testing.T) {
	clock := &manualClock{now: time.Unix(100, 0)}
	factory := &replayGenerationFactory{}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{Clock: clock, IdleTimeout: time.Minute})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	feed := func(seq uint32, payload string) {
		env := replayDataEnvelope(t, time.Unix(5000, 0), seq, true, payload)
		env.Source.Kind = SourceLiveCapture
		require.NoError(t, engine.Assemble(env))
	}
	feed(1, "old")
	clock.now = time.Unix(160, 0)
	engine.flushOlder()
	require.EqualValues(t, 1, factory.completed.Load())
	// A live admission sampled before maintenance may acquire its shard lock
	// afterward. Its effective age cannot move that shard's clock backward.
	clock.now = time.Unix(120, 0)
	feed(100, "new")
	clock.now = time.Unix(219, 999999999)
	engine.flushOlder()
	require.EqualValues(t, 1, factory.completed.Load())
	clock.now = time.Unix(220, 0)
	engine.flushOlder()
	require.EqualValues(t, 2, factory.completed.Load())
}

func TestReassemblyTransitionAdapterPreservesSelectedReplayTime(t *testing.T) {
	clock := &manualClock{now: time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)}
	factory := &replayGenerationFactory{}
	engine := NewReassemblyEngine(factory, ReassemblyConfig{Clock: clock, IdleTimeout: time.Minute})
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	at := time.Unix(100, 0)
	require.NoError(t, engine.Assemble(replayDataEnvelope(t, at, 1, true, "old")))
	feed := func(physical time.Time, seq uint32, payload string) {
		env := replayDataEnvelope(t, physical, seq, false, payload)
		packet := env.Packet()
		require.NoError(t, engine.AssembleTCP(packet.NetworkLayer().NetworkFlow(), packet.TransportLayer().(*layers.TCP), physical))
	}
	feed(at.Add(time.Second), 5, "before")
	require.Zero(t, factory.completed.Load(), "transition adapter cannot substitute wall time after replay selection")
	require.Equal(t, at.Add(time.Second), engine.latestCaptureTime)
	feed(at.Add(time.Minute+time.Second), 11, "late")
	require.EqualValues(t, 1, factory.completed.Load())
	require.Equal(t, "oldbefore", string(factory.streams[0].data))
	require.Equal(t, "late", string(factory.streams[1].data))
}
