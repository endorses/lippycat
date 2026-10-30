package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func tcpAdmissionRuntime(t *testing.T, limit int) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("node")
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 64, SinkQueueSize: 64, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, dispatcher.Register(sink))
	runtime, err := New(Config{Dispatcher: dispatcher, MaxReassemblyStreams: limit})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(context.Background()))
	t.Cleanup(func() {
		runtime.Close()
		require.NoError(t, dispatcher.Close(context.Background()))
	})
	return runtime, dispatcher, sink
}

func TestRuntimeTCPAdmissionPreservesSplitHTTPAtCapacity(t *testing.T) {
	r, dispatcher, sink := tcpAdmissionRuntime(t, 1)
	source := Source{NodeID: "node", CaptureSource: "fixture", InterfaceName: "fixture"}
	at := time.Unix(100, 0)
	prefix := "GET /kept HTTP/1.1\r\nHost: "
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", at)))
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", prefix, at)))
	var admitted *applicationStream
	for _, stream := range r.activeTCPFlows {
		admitted = stream
	}
	require.NotNil(t, admitted)
	// Repeated attempts by another tuple must not close the admitted parser or
	// retain rejected connections. Attempts are counted even for one tuple.
	for range 2 {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.21", "192.0.2.80", false, 500, 0, "S", "", at)))
	}
	// The opposite direction consumes the existing connection's slot.
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 900, 101, "SA", "", at)))
	require.Len(t, r.activeTCPFlows, 1)
	require.False(t, admitted.completed)
	require.Equal(t, uint64(2), r.Stats().ReassemblyRejected)
	require.Zero(t, r.Stats().ReassemblyEvicted)
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	for _, event := range sink.events {
		require.NotEqual(t, events.KindHTTP, event.Kind(), "an incomplete request must remain buffered")
	}
	sink.mu.Unlock()

	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101+uint32(len(prefix)), 901, "A", "example.test\r\n\r\n", at)))
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var requests []events.HTTPEvent
	for _, event := range sink.events {
		if request, ok := event.(events.HTTPEvent); ok {
			requests = append(requests, request)
		}
	}
	require.Len(t, requests, 1)
	require.Equal(t, "/kept", requests[0].URI)
	require.Equal(t, "example.test", requests[0].Host)
}

func TestRuntimeTCPAdmissionCapacityReturnsOnlyAfterConnectionCompletes(t *testing.T) {
	r, _, _ := tcpAdmissionRuntime(t, 1)
	source := Source{NodeID: "node"}
	at := time.Unix(110, 0)
	for _, reverse := range []bool{false, true} {
		seq, ack, flags := uint32(100), uint32(0), "S"
		if reverse {
			seq, ack, flags = 900, 101, "SA"
		}
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, ack, flags, "", at)))
	}
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.21", "192.0.2.80", false, 500, 0, "S", "", at)))
	require.Equal(t, uint64(1), r.Stats().ReassemblyRejected)
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "R", "", at)))
	require.Len(t, r.activeTCPFlows, 1, "closing one direction must not release the connection slot")
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 901, 0, "R", "", at)))
	require.Empty(t, r.activeTCPFlows)
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.21", "192.0.2.80", false, 500, 0, "S", "", at)))
	require.Len(t, r.activeTCPFlows, 1, "previous refusal must not prevent later admission")
	require.Equal(t, uint64(1), r.Stats().ReassemblyRejected)
}

func TestRuntimeTCPTupleReplacementRetainsAdmissionOwnership(t *testing.T) {
	r, _, _ := tcpAdmissionRuntime(t, 1)
	source := Source{NodeID: "node"}
	at := time.Unix(120, 0)
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", at)))
	var key reassemblyFlowKey
	var old *applicationStream
	for key, old = range r.activeTCPFlows {
	}
	require.NotNil(t, old)
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 500, 0, "S", "", at.Add(time.Millisecond))))
	require.Len(t, r.activeTCPFlows, 1)
	replacement := r.activeTCPFlows[key]
	require.NotNil(t, replacement)
	require.NotSame(t, old, replacement)
	require.True(t, old.completed)
	require.False(t, replacement.completed)
	// A SYN retransmission keeps the new owner; neither it nor a repeated old
	// completion can erase or double-release the replacement's slot.
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 500, 0, "S", "", at.Add(time.Millisecond))))
	require.True(t, old.ReassemblyComplete(nil))
	require.Same(t, replacement, r.activeTCPFlows[key])
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.21", "192.0.2.80", false, 700, 0, "S", "", at.Add(time.Millisecond))))
	require.Equal(t, uint64(1), r.Stats().ReassemblyRejected, "replacement must remain counted against capacity")
}

func TestRuntimeTCPOrphanControlsDoNotReserveAdmission(t *testing.T) {
	r, _, _ := tcpAdmissionRuntime(t, 1)
	source := Source{NodeID: "node", InterfaceName: "fixture"}
	at := time.Unix(130, 0)
	for i := range 8 {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", i%2 == 0, 100, 0, "R", "", at)))
		require.NoError(t, r.ObservePacket(source, tcpPacketFlags(t, uint16(40000+i), 80, 100, false, true, nil, at)))
	}
	require.Empty(t, r.activeTCPFlows)
	require.Equal(t, uint64(16), r.tcpAssembler.OrphanControls())
	require.Zero(t, r.Stats().ReassemblyRejected)
	require.Zero(t, r.tcpAssembler.FlushAll(), "orphan controls must not leave native connections")
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", at)))
	require.Len(t, r.activeTCPFlows, 1)
}
