package upstream

import (
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func TestPacketHandoffCallbackAfterWholeSendAcrossReplacement(t *testing.T) {
	var count, legacy atomic.Uint64
	callback := func(n uint64) { count.Add(n) }
	m := NewManager(Config{RecordPacketHandoff: callback}, &legacy)
	t.Cleanup(m.Disconnect)
	failed := startTestGeneration(m, &failingStream{err: errors.New("send failed")}, 1)
	m.Forward(&data.PacketBatch{Packets: []*data.CapturedPacket{{}, {}}})
	require.Eventually(t, func() bool { return failed.ctx.Err() != nil }, time.Second, time.Millisecond)
	stopTestGeneration(failed)
	require.Zero(t, count.Load())
	for i := range 2 {
		if i == 1 {
			m = NewManager(Config{RecordPacketHandoff: callback}, &legacy)
			t.Cleanup(m.Disconnect)
		}
		stream := &detectingStream{release: make(chan struct{})}
		generation := startTestGeneration(m, stream, 1)
		m.Forward(&data.PacketBatch{Sequence: 1, Packets: []*data.CapturedPacket{{}, {}}})
		require.Eventually(t, func() bool { return stream.inSend.Load() == 1 }, time.Second, time.Millisecond)
		require.Equal(t, uint64(i*2), count.Load(), "queued or in-flight work is not a completed handoff")
		close(stream.release)
		require.Eventually(t, func() bool { return count.Load() == uint64((i+1)*2) }, time.Second, time.Millisecond)
		stopTestGeneration(generation)
	}
	require.EqualValues(t, 4, count.Load(), "repeated sends and manager replacements share processor work ownership")
	require.Zero(t, legacy.Load(), "configured callback replaces the compatibility increment")
}

func TestLegacyPacketHandoffCounterSaturates(t *testing.T) {
	var count atomic.Uint64
	count.Store(math.MaxUint64 - 1)
	m := NewManager(Config{}, &count)
	t.Cleanup(m.Disconnect)
	stream := &detectingStream{}
	generation := startTestGeneration(m, stream, 1)
	m.Forward(&data.PacketBatch{Packets: []*data.CapturedPacket{{}, {}}})
	require.Eventually(t, func() bool { return count.Load() == math.MaxUint64 }, time.Second, time.Millisecond)
	stopTestGeneration(generation)
	require.Equal(t, uint64(math.MaxUint64), count.Load())
}
