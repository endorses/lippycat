//go:build all

package hunter

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/events"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type runtimeHealthPeer struct {
	initializationBarrierPeer
	reports chan management.HunterStatus
}

func (p *runtimeHealthPeer) Heartbeat(stream management.ManagementService_HeartbeatServer) error {
	for {
		report, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := stream.Send(&management.ProcessorHeartbeat{TimestampNs: report.TimestampNs, Status: management.ProcessorStatus_PROCESSOR_HEALTHY}); err != nil {
			return err
		}
		select {
		case p.reports <- report.Status:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

type runtimeHealthCapture struct{ buffer *corecapture.PacketBuffer }

func (c runtimeHealthCapture) GetPacketBuffer() *corecapture.PacketBuffer { return c.buffer }

type runtimeHealthForwarder struct {
	capture runtimeHealthCapture
	stats   *stats.Collector
}

func (f runtimeHealthForwarder) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	m := forwarding.New(forwarding.Config{BatchSize: 1, BatchTimeout: time.Second, DeferAdmission: true}, f.stats, f.capture, ctx, make(chan *pipeline.PacketBatch))
	m.SetStream(stream)
	return m
}

func TestActualDurableSinkFaultSurvivesHealthyHeartbeatAcknowledgements(t *testing.T) {
	testActualRuntimeFaultWithHealthyHeartbeat(t, false)
}

func TestActualProducerExhaustionSurvivesHealthyHeartbeatAcknowledgements(t *testing.T) {
	testActualRuntimeFaultWithHealthyHeartbeat(t, true)
}

func testActualRuntimeFaultWithHealthyHeartbeat(t *testing.T, exhaustProducer bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	peer := &runtimeHealthPeer{initializationBarrierPeer: initializationBarrierPeer{registration: make(chan struct{}, 1), accept: make(chan struct{})}, reports: make(chan management.HunterStatus, 1)}
	close(peer.accept)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	h, err := New(eventFixtureConfig(t, Config{HunterID: "health-sink-edge", ProcessorAddr: listener.Addr().String(), ForwardMode: "events", EventSpoolDir: t.TempDir(), EventDeliveryProfile: "reliable"}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(ctx)
	t.Cleanup(func() {
		h.cancel()
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			closeErr := h.eventDispatcher.Close(context.Background())
			if exhaustProducer {
				require.NoError(t, closeErr)
			} else {
				require.ErrorIs(t, closeErr, eventspool.ErrClosed)
			}
		}
		require.NoError(t, h.eventSpool.Close())
		require.NoError(t, h.Close())
	})
	if exhaustProducer {
		const session = "30313233343536373839616263646566"
		h.eventSpool, err = eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: h.config.EventSpoolDir}))
		require.NoError(t, err)
		require.NoError(t, h.eventSpool.BindSessionPolicy(h.eventSessionPolicy(session)))
		producer, err := events.ResumeLiveProducer(h.config.HunterID, session, ^uint64(0)-1)
		require.NoError(t, err)
		h.eventForwarder, h.eventDispatcher, h.eventRuntime, err = h.newEventPipeline(h.eventSpool, producer, 1)
		require.NoError(t, err)
	} else {
		// Exercise a durable sink fault after identity assignment. The hunter
		// production gate correctly rejects a closed store before assigning IDs.
		producer, producerErr := events.NewLiveProducer(h.config.HunterID)
		require.NoError(t, producerErr)
		h.eventSpool, err = eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: h.config.EventSpoolDir}))
		require.NoError(t, err)
		require.NoError(t, h.eventSpool.BindSessionPolicy(h.eventSessionPolicy(producer.SessionID())))
		h.eventForwarder, err = h.newEventForwarder(h.eventSpool, producer.SessionID())
		require.NoError(t, err)
		sink, sinkErr := eventforwarding.NewSink(h.eventForwarder, 1, 1)
		require.NoError(t, sinkErr)
		h.eventDispatcher, err = events.NewDispatcher(events.Config{QueueSize: 8, SinkQueueSize: 8, Producer: producer, OnTerminalError: h.failTerminal})
		require.NoError(t, err)
		require.NoError(t, h.eventDispatcher.Register(sink))
		require.NoError(t, h.eventDispatcher.Start(h.ctx))
	}
	buffer, err := corecapture.NewPacketBufferWithConfig(ctx, corecapture.PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	t.Cleanup(buffer.Close)
	capture := runtimeHealthCapture{buffer}
	// Keep this transport lifetime independent of the failed producer owner:
	// cancellation must not conceal whether a healthy ACK overwrites its fault.
	m := connection.New(connection.Config{HunterID: h.config.HunterID, ProcessorAddr: listener.Addr().String(), ForwardMode: "packets", HasTerminalFault: h.hasTerminalFault}, h.statsCollector, h.filterManager, capture, runtimeHealthForwarder{capture, h.statsCollector}, nil)
	var workers sync.WaitGroup
	m.Start(ctx, &workers)
	t.Cleanup(func() { m.Stop(); workers.Wait() })
	_, err = m.WaitAcceptedMode(ctx)
	require.NoError(t, err)
	observe := func(want management.HunterStatus) {
		t.Helper()
		require.NoError(t, m.PublishHeartbeat(ctx))
		select {
		case status := <-peer.reports:
			require.Equal(t, want, status)
		case <-ctx.Done():
			t.Fatal("heartbeat was not observed")
		}
	}
	observe(management.HunterStatus_STATUS_HEALTHY)
	var wantCause error = eventspool.ErrClosed
	if exhaustProducer {
		wantCause = events.ErrProducerSequenceExhausted
		require.True(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("final-producer-health.test")))
		require.NoError(t, h.eventDispatcher.Flush(ctx))
		require.False(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("exhausted-producer-health.test")))
	} else {
		require.NoError(t, h.eventSpool.Close())
		require.True(t, h.eventDispatcher.Enqueue(terminalFaultDNSEvent("durability-health.test")))
	}
	select {
	case <-h.ctx.Done():
	case <-ctx.Done():
		t.Fatal("durable sink did not publish its terminal cause")
	}
	first := h.terminalError()
	require.ErrorIs(t, first, wantCause)
	require.NoError(t, ctx.Err(), "transport remains usable after the producer is stopped")
	for range 3 {
		observe(management.HunterStatus_STATUS_ERROR)
		h.failTerminal(errors.New("later owner cleanup failure"))
		require.Same(t, first, h.terminalError())
	}
}

// The independent transport intentionally does not publish registration filters
// into the source whose authority transaction is under test.
type runtimeHealthTransportFilters struct{}

func (runtimeHealthTransportFilters) GetFilterCount() int                          { return 0 }
func (runtimeHealthTransportFilters) SetInitialFilters([]*management.Filter) error { return nil }
func (runtimeHealthTransportFilters) ApplyPendingInitial()                         {}
func (runtimeHealthTransportFilters) Subscribe(ctx, _ context.Context, _ management.ManagementServiceClient) {
	<-ctx.Done()
}

func TestActualAuthorityPublicationFailureSurvivesHealthyHeartbeatAcknowledgements(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	peer := &runtimeHealthPeer{initializationBarrierPeer: initializationBarrierPeer{registration: make(chan struct{}, 1), accept: make(chan struct{})}, reports: make(chan management.HunterStatus, 1)}
	close(peer.accept)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	h, err := New(eventFixtureConfig(t, Config{HunterID: "authority-health-edge", ProcessorAddr: listener.Addr().String(), ForwardMode: "packets"}))
	require.NoError(t, err)
	h.ctx, h.cancel = context.WithCancel(ctx)
	t.Cleanup(func() { h.cancel(); require.NoError(t, h.Close()) })

	// Real native setup and publication are exercised without opening a live
	// receiving socket. The old file-backed source is held until source join;
	// its replacement fails after the new application authority has committed.
	packet := offlineRawPacket(t, 1).Packet
	file, err := os.CreateTemp(t.TempDir(), "authority-health-*.pcap")
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, writer.WritePacket(packet.Metadata().CaptureInfo, packet.Data()))
	require.NoError(t, file.Close())
	installer := &publicationHeldInstaller{entered: make(chan struct{})}
	var opens atomic.Int32
	h.captureManager = huntercapture.New(huntercapture.Config{HunterID: h.config.HunterID, BufferSize: 1, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		if opens.Add(1) > 1 {
			return []pcaptypes.PcapInterface{&publicationFailedSource{}}
		}
		return []pcaptypes.PcapInterface{&lifecycleCaptureInterface{path: file.Name()}}
	}}, ctx)
	t.Cleanup(h.captureManager.Stop)
	h.applicationFilter, err = NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(h.applicationFilter.Close)
	h.filterManager = filtering.New(h.config.HunterID, h.captureManager, h)
	h.filterManager.SetApplicationFilterUpdater(h.applicationFilter)
	old := []*management.Filter{{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}, {Id: "identity", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}}
	next := []*management.Filter{{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "tcp", Enabled: true}, {Id: "identity", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "0.0.0.0/0", Enabled: true}}
	require.NoError(t, h.filterManager.SetInitialFilters(old))
	require.NoError(t, h.captureManager.Start(old))
	select {
	case <-installer.entered:
	case <-ctx.Done():
		t.Fatal("old source did not reach native observation")
	}
	h.filterManager.SetPolicyChangeCoordinator(h)
	buffer, err := corecapture.NewPacketBufferWithConfig(ctx, corecapture.PacketBufferConfig{RegularCapacity: 1, SIPCapacity: 1, OutputCapacity: 1})
	require.NoError(t, err)
	t.Cleanup(buffer.Close)
	capture := runtimeHealthCapture{buffer}
	m := connection.New(connection.Config{HunterID: h.config.HunterID, ProcessorAddr: listener.Addr().String(), ForwardMode: "packets", HasTerminalFault: h.hasTerminalFault, CaptureActivated: func() bool { return h.captureManager.ActiveCaptureEpoch() != "" }, CaptureAuthorityAllowed: func(now time.Time) bool { return h.filterManager.CaptureAuthorityStatus(now).Allowed }}, h.statsCollector, runtimeHealthTransportFilters{}, capture, runtimeHealthForwarder{capture, h.statsCollector}, nil)
	var workers sync.WaitGroup
	m.Start(ctx, &workers)
	t.Cleanup(func() { m.Stop(); workers.Wait() })
	_, err = m.WaitAcceptedMode(ctx)
	require.NoError(t, err)
	observe := func(want management.HunterStatus) {
		t.Helper()
		require.NoError(t, m.PublishHeartbeat(ctx))
		select {
		case status := <-peer.reports:
			require.Equal(t, want, status)
		case <-ctx.Done():
			t.Fatal("heartbeat was not observed")
		}
	}
	observe(management.HunterStatus_STATUS_HEALTHY)
	require.NoError(t, h.filterManager.SetInitialFilters(next))
	err = h.filterManager.ApplyPendingInitialE()
	require.ErrorIs(t, err, os.ErrPermission)
	require.True(t, sharedfilter.IsPolicyPublished(err), "failure follows committed application authority")
	require.True(t, h.hasTerminalFault(), "the production policy coordinator must latch the published failure")
	first := h.terminalError()
	require.ErrorIs(t, first, os.ErrPermission)
	require.False(t, h.filterManager.CaptureAllowed(time.Now()))
	require.False(t, h.captureManager.CaptureActive())
	require.Equal(t, next, h.filterManager.GetFilters(), "failed installation cannot restore prior authority")
	for range 3 {
		observe(management.HunterStatus_STATUS_ERROR)
		require.Same(t, first, h.terminalError())
	}
}
