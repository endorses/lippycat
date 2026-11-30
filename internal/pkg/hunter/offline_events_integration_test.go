//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// The gate forwards to the real processor ingress. Only its ACK transmission
// is held: receiver admission and sender custody remain production behavior.
type finiteEventGate struct {
	eventsv1.UnimplementedEventServiceServer
	client        eventsv1.EventServiceClient
	block         bool
	entered       chan struct{}
	once          sync.Once
	binding       eventdest.Binding
	recordBatches atomic.Bool
	batchesMu     sync.Mutex
	batches       []*eventsv1.ProtocolEventBatch
}

func (g *finiteEventGate) StreamEvents(stream eventsv1.EventService_StreamEventsServer) error {
	if err := eventdest.ValidateRequest(stream.Context(), g.binding.DestinationID); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	if g.binding != (eventdest.Binding{}) {
		var err error
		ctx, err = eventdest.WithBinding(ctx, g.binding)
		if err != nil {
			return err
		}
	}
	// The gate delays ACKs on behalf of the registered test peer.
	const registrationKey = "lippycat-event-stream-generation-bin"
	generations := metadata.ValueFromIncomingContext(stream.Context(), registrationKey)
	for _, value := range generations {
		ctx = metadata.AppendToOutgoingContext(ctx, registrationKey, value)
	}
	peer, err := g.client.StreamEvents(ctx)
	if err != nil {
		return err
	}
	if g.binding != (eventdest.Binding{}) || len(generations) != 0 {
		headers, err := peer.Header()
		if err != nil {
			return err
		}
		if g.binding != (eventdest.Binding{}) {
			if err := eventdest.VerifyResponse(peer.Context(), headers, g.binding); err != nil {
				return err
			}
		}
		if err := stream.SendHeader(headers); err != nil {
			return err
		}
	}
	result := make(chan error, 2)
	go func() {
		for {
			message, err := stream.Recv()
			if err != nil {
				result <- err
				return
			}
			if batch := message.GetBatch(); batch != nil && g.recordBatches.Load() {
				g.batchesMu.Lock()
				g.batches = append(g.batches, batch)
				g.batchesMu.Unlock()
			}
			if err = peer.Send(message); err != nil {
				result <- err
				return
			}
		}
	}()
	go func() {
		for {
			control, err := peer.Recv()
			if err != nil {
				result <- err
				return
			}
			if g.block && control.Kind == eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK {
				g.once.Do(func() { close(g.entered) })
				<-ctx.Done()
				result <- ctx.Err()
				return
			}
			if err = stream.Send(control); err != nil {
				result <- err
				return
			}
		}
	}()
	first := <-result
	cancel()
	<-result // Join both proxy pumps before releasing this RPC owner.
	return first
}

type finiteEventFixture struct {
	h             *Hunter
	path          string
	receiver      *failoverProcessorRuntime
	gate          *finiteEventGate
	heartbeat     *finiteHeartbeatControl
	registrations *atomic.Uint32
}

func newFiniteEventFixture(t *testing.T, profile string, packets []capture.PacketInfo, corrupt, blockACK, blockHeartbeat bool, configure ...func(*Config)) *finiteEventFixture {
	t.Helper()
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	var binding eventdest.Binding
	if profile == "reliable" {
		binding = eventFixtureBinding(t, certificate)
	}
	receiver := startFailoverProcessor(t, processor.Config{ProcessorID: "finite-events", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, EventIngressProfile: profile, EventDestinationID: binding.DestinationID, EventIngressWALDirectory: filepath.Join(t.TempDir(), "private-wal"), EventQueueSize: 32, GracefulShutdownTimeout: 100 * time.Millisecond}, pair, roots, events.KindDHCP, events.KindNTP, events.KindConn, events.KindSMTP, events.KindFileMetadata, events.KindHTTP)
	// Management and ingress share the same receiver registration and policy owner.
	conn, err := grpc.NewClient(receiver.address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: roots})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	gate := &finiteEventGate{client: eventsv1.NewEventServiceClient(conn), block: blockACK, entered: make(chan struct{}), binding: binding}
	heartbeat := &finiteHeartbeatControl{block: blockHeartbeat, entered: make(chan struct{}), release: make(chan struct{}), retired: make(chan struct{})}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	registrations := new(atomic.Uint32)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots})), grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if info.FullMethod == management.ManagementService_RegisterHunter_FullMethodName {
			registrations.Add(1)
		}
		return handler(ctx, request)
	}), grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == management.ManagementService_Heartbeat_FullMethodName {
			defer heartbeat.retireOnce.Do(func() { close(heartbeat.retired) })
		}
		return handler(srv, finiteReceiptGate{ServerStream: stream, heartbeat: heartbeat})
	}))
	management.RegisterManagementServiceServer(server, receiver.p)
	eventsv1.RegisterEventServiceServer(server, gate)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		err := <-served
		if !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})
	path := filepath.Join(t.TempDir(), "events.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, packet := range packets {
		require.NoError(t, writer.WritePacket(packet.Packet.Metadata().CaptureInfo, packet.Packet.Data()))
	}
	if corrupt {
		for _, v := range []uint32{1700000001, 0, 64, 64} {
			require.NoError(t, binary.Write(file, binary.LittleEndian, v))
		}
		_, err = file.Write([]byte{1, 2})
		require.NoError(t, err)
	}
	require.NoError(t, file.Close())
	config := Config{HunterID: "finite-event-edge", OfflineFiles: []string{path}, Processors: []failover.Endpoint{{Address: listener.Addr().String()}}, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, BufferSize: 8, NoFilterPolicy: "allow", ForwardMode: "events", EventDeliveryProfile: profile, EventDestination: binding, EventSpoolDir: t.TempDir(), TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, SendTimeout: time.Second}
	for _, configure := range configure {
		configure(&config)
	}
	h, err := New(config)
	require.NoError(t, err)
	heartbeat.settled = h.finiteCaptureCompleted.Load
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	return &finiteEventFixture{h, path, receiver, gate, heartbeat, registrations}
}
func finiteNTPPackets(t *testing.T) []capture.PacketInfo {
	t.Helper()
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	return packets[3:]
}

// A native publisher can fail while draining a preceding observation or after
// consuming the current original. Only the former abandons a dequeued input.
type failingFiniteVoIPPublisher struct {
	faultAt   string
	fault     error
	processed int
}

func (p *failingFiniteVoIPPublisher) FinishCapture(context.Context) error { return nil }

func (p *failingFiniteVoIPPublisher) failAt(stage string) error {
	if stage == p.faultAt {
		return p.fault
	}
	return nil
}
func (p *failingFiniteVoIPPublisher) SetFinitePublication(bool) {}
func (p *failingFiniteVoIPPublisher) PrepareFiniteReplayObservation(context.Context, time.Time) error {
	return p.failAt("prepare")
}
func (p *failingFiniteVoIPPublisher) CommitFiniteReplayObservation(time.Time) error {
	return p.failAt("commit")
}
func (p *failingFiniteVoIPPublisher) DrainFinitePublication(context.Context) {}
func (p *failingFiniteVoIPPublisher) FinitePublicationError() error          { return p.failAt("publication") }
func (p *failingFiniteVoIPPublisher) ProcessPacket(capture.PacketInfo) bool {
	p.processed++
	return false
}

func TestFiniteVoIPEventsReportReplayRetirementToProcessor(t *testing.T) {
	rtp, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 14000, 23000,
		[]byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7}, time.Unix(1700000000, 0))
	require.NoError(t, err)
	for _, stage := range []string{"prepare", "commit", "publication"} {
		t.Run(stage, func(t *testing.T) {
			f := newFiniteEventFixture(t, "memory_only", []capture.PacketInfo{rtp}, false, false, false, func(c *Config) { c.VoIPMode, c.VoIPEventUDPOnly = true, true })
			publisher := &failingFiniteVoIPPublisher{faultAt: stage, fault: errors.New("native replay publisher failed")}
			f.h.SetPacketProcessor(publisher)
			_, _, done := runFiniteHunter(t, f.h)
			require.ErrorIs(t, finiteHunterResult(t, done), publisher.fault)
			wantRetired := uint64(1)
			wantProcessed := 0
			if stage == "publication" {
				wantRetired = 0
				wantProcessed = 1
			}
			require.Equal(t, wantProcessed, publisher.processed)
			status, err := f.receiver.client.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: f.h.config.HunterID})
			require.NoError(t, err)
			topology, err := f.receiver.client.GetTopology(t.Context(), &management.TopologyRequest{})
			require.NoError(t, err)
			require.Len(t, status.Hunters, 1)
			require.Len(t, topology.Processor.Hunters, 1)
			for _, stats := range []*management.HunterStats{status.Hunters[0].Stats, topology.Processor.Hunters[0].Stats} {
				require.NotNil(t, stats)
				require.NotNil(t, stats.CaptureQueueRetiredPacketProducts)
				require.Equal(t, wantRetired, stats.GetCaptureQueueRetiredPacketProducts())
				require.Equal(t, f.h.statsCollector.ToProto(0).CounterEpoch, stats.CounterEpoch)
				require.Zero(t, stats.BatchChannelDrops)
				require.Zero(t, stats.PacketsDropped)
				require.Zero(t, stats.GetRetirementDiscards())
			}
		})
	}
}

func TestFiniteHunterEventsDrainRealEOFAndCorruptPrefix(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		for _, corrupt := range []bool{false, true} {
			t.Run(profile+map[bool]string{false: "/EOF", true: "/corruption"}[corrupt], func(t *testing.T) {
				packets := finiteNTPPackets(t)
				f := newFiniteEventFixture(t, profile, packets, corrupt, false, false)
				_, _, done := runFiniteHunter(t, f.h)
				err := finiteHunterResult(t, done)
				if corrupt {
					require.Error(t, err)
					require.True(t, f.h.hasFiniteSourceFault())
				} else {
					require.NoError(t, err)
				}
				require.True(t, f.h.finiteCaptureCompleted.Load())
				snapshot := f.h.eventSpool.CompletionSnapshot()
				require.Zero(t, snapshot.Status.PendingRecords)
				require.Zero(t, snapshot.Status.PendingLosses)
				require.Equal(t, snapshot.LastBatchSequence, snapshot.RetiredBatchSequence)
				got := make([]events.NTPEvent, 0, 2)
				var connSeen bool
				deadline := time.NewTimer(5 * time.Second)
				defer deadline.Stop()
				for len(got) < 2 || !connSeen {
					select {
					case event := <-f.receiver.sink.received:
						switch value := event.(type) {
						case events.NTPEvent:
							got = append(got, value)
						case events.ConnEvent:
							connSeen = true
						}
					case <-deadline.C:
						t.Fatal("accepted EOF event tail was not delivered")
					}
				}
				for i, event := range got {
					env := event.Envelope()
					require.Equal(t, packets[i].Packet.Metadata().Timestamp, env.Timestamp)
					require.Equal(t, "finite-event-edge", env.NodeID)
					require.Equal(t, snapshot.ProducerSessionID, env.ProducerSessionID)
					require.Equal(t, f.path, env.Provenance.InputFile)
					require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
				}
				require.NotEmpty(t, snapshot.ProducerSessionID)
			})
		}
	}
}
func TestFiniteHunterEventsEmptyInputCompletes(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			f := newFiniteEventFixture(t, profile, nil, false, false, false)
			_, _, done := runFiniteHunter(t, f.h)
			require.NoError(t, finiteHunterResult(t, done))
			snapshot := f.h.eventSpool.CompletionSnapshot()
			require.Zero(t, snapshot.LastEventSequence)
			require.Zero(t, snapshot.Status.PendingRecords)
			require.True(t, f.h.finiteCaptureCompleted.Load())
		})
	}
}

func TestFiniteHunterEventsCancellationKeepsUnacknowledgedCustody(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			f := newFiniteEventFixture(t, profile, finiteNTPPackets(t), false, true, false)
			_, cancel, done := runFiniteHunter(t, f.h)
			select {
			case <-f.gate.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("receiver ACK not reached")
			}
			require.False(t, f.h.finiteCaptureCompleted.Load())
			select {
			case err := <-done:
				t.Fatalf("completed before ACK: %v", err)
			default:
			}
			cancel()
			err := finiteHunterResult(t, done)
			require.ErrorIs(t, err, context.Canceled)
			snapshot := f.h.eventSpool.CompletionSnapshot()
			require.Positive(t, snapshot.Status.PendingRecords)
			require.Less(t, snapshot.RetiredBatchSequence, snapshot.LastBatchSequence)
		})
	}
}

func TestFiniteHunterEventsWaitForFinalHeartbeatACK(t *testing.T) {
	f := newFiniteEventFixture(t, "reliable", finiteNTPPackets(t), false, false, true)
	_, _, done := runFiniteHunter(t, f.h)
	select {
	case <-f.heartbeat.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("final heartbeat not reached")
	}
	select {
	case err := <-done:
		t.Fatalf("completed before final status acknowledgement: %v", err)
	default:
	}
	close(f.heartbeat.release)
	require.NoError(t, finiteHunterResult(t, done))
}

// This predicate blocks the real event consumer while the bounded capture
// lanes fill, making an in-pass input change deterministic without a timer.
type finiteEventSelectionBarrier struct {
	entered, release chan struct{}
	calls            atomic.Int32
	finished         atomic.Bool
}

func (p *finiteEventSelectionBarrier) ProcessPacket(capture.PacketInfo) bool {
	n := p.calls.Add(1)
	if n == 1 {
		close(p.entered)
		<-p.release
	}
	return n <= 2
}
func (p *finiteEventSelectionBarrier) FinishCapture(context.Context) error {
	p.finished.Store(true)
	return nil
}
func TestFiniteHunterEventsChangedInputDrainsAcceptedPrefix(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			pair := finiteNTPPackets(t)
			packets := make([]capture.PacketInfo, 128)
			for i := range packets {
				packets[i] = pair[i%2]
			}
			f := newFiniteEventFixture(t, profile, packets, false, false, false)
			barrier := &finiteEventSelectionBarrier{entered: make(chan struct{}), release: make(chan struct{})}
			unblock := sync.OnceFunc(func() { close(barrier.release) })
			f.h.SetPacketProcessor(barrier)
			_, _, done := runFiniteHunter(t, f.h)
			t.Cleanup(unblock)
			select {
			case <-barrier.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("native event predicate not reached")
			}
			// The original-record counter increments before the post-read identity
			// check. Wait for actual FIFO ownership instead: while the first
			// predicate is blocked, an output product proves the second original
			// passed validation and is available to the same event consumer.
			require.Eventually(t, func() bool {
				return f.h.captureManager.GetPacketBuffer().Snapshot().OutputLength >= 1
			}, 5*time.Second, time.Millisecond, "second valid original must be queued before changing its input")
			stat, err := os.Stat(f.path)
			require.NoError(t, err)
			require.NoError(t, os.Chtimes(f.path, stat.ModTime().Add(time.Hour), stat.ModTime().Add(time.Hour)))
			unblock()
			require.ErrorIs(t, finiteHunterResult(t, done), offline.ErrSourceChanged)
			require.True(t, barrier.finished.Load())
			require.GreaterOrEqual(t, barrier.calls.Load(), int32(2))
			require.True(t, f.h.hasFiniteSourceFault())
			require.True(t, f.h.finiteCaptureCompleted.Load())
			snapshot := f.h.eventSpool.CompletionSnapshot()
			require.Zero(t, snapshot.Status.PendingRecords)
			require.Positive(t, snapshot.LastEventSequence)
			// Accepted records preceding discovery retain their original capture time.
			for i := 0; i < 2; i++ {
				event := f.receiver.sink.nextNTP(t)
				require.Equal(t, pair[i].Packet.Metadata().Timestamp, event.Envelope().Timestamp)
			}
		})
	}
}

func TestFiniteHunterEventsPreserveEpochAndBackwardPhysicalTimes(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		for _, times := range [][2]time.Time{{time.Unix(0, 0).UTC(), time.Unix(1, 0).UTC()}, {time.Unix(20, 0).UTC(), time.Unix(10, 0).UTC()}} {
			t.Run(profile+"/"+times[0].String(), func(t *testing.T) {
				packets := finiteNTPPackets(t)
				for i := range packets {
					packets[i].Packet.Metadata().Timestamp = times[i]
				}
				f := newFiniteEventFixture(t, profile, packets, false, false, false)
				_, _, done := runFiniteHunter(t, f.h)
				require.NoError(t, finiteHunterResult(t, done))
				for i := 0; i < 2; i++ {
					event := f.receiver.sink.nextNTP(t)
					require.Equal(t, times[i], event.Envelope().Timestamp)
					require.Equal(t, f.path, event.Envelope().Provenance.InputFile)
				}
			})
		}
	}
}
func TestFiniteHunterDHCPRetransmissionUsesPassHighWater(t *testing.T) {
	inputs, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	// An independent NTP request at 8s precedes the DHCP retry at 5s in file order.
	packets := []capture.PacketInfo{inputs[0], inputs[3], inputs[2], inputs[1]}
	for i, second := range []time.Duration{0, 8, 5, 16} {
		packets[i].Packet.Metadata().Timestamp = eventfixture.BaseTime.Add(second * time.Second)
	}
	f := newFiniteEventFixture(t, "reliable", packets, false, false, false, func(cfg *Config) {
		policy := eventconfig.Default()
		policy.DHCP.Timeout = 10 * time.Second
		cfg.EventAnalysis = &policy
	})
	_, _, done := runFiniteHunter(t, f.h)
	require.NoError(t, finiteHunterResult(t, done))
	var got []events.DHCPEvent
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for len(got) < 3 {
		select {
		case event := <-f.receiver.sink.received:
			if value, ok := event.(events.DHCPEvent); ok {
				got = append(got, value)
			}
		case <-deadline.C:
			t.Fatal("missing DHCP observations at processor")
		}
	}
	for i, second := range []time.Duration{0, 5, 16} {
		require.Equal(t, eventfixture.BaseTime.Add(second*time.Second), got[i].Envelope().Timestamp)
		require.Equal(t, f.path, got[i].Envelope().Provenance.InputFile)
	}
	require.Equal(t, events.AssociationRequest, got[0].Association)
	require.Equal(t, events.AssociationRequest, got[1].Association)
	require.Equal(t, events.AssociationUnique, got[2].Association)
	require.NotEmpty(t, got[0].AssociationID)
	require.Equal(t, got[0].AssociationID, got[1].AssociationID)
	require.Equal(t, got[0].AssociationID, got[2].AssociationID)
}

func TestFiniteHunterEventsDrainRecoveredPrefixBeforeNewTail(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			f := newFiniteEventFixture(t, profile, finiteNTPPackets(t), false, false, false)
			const session = "30313233343536373839616263646566"
			spool, err := eventspool.Open(eventspool.Config{Directory: f.h.config.EventSpoolDir, DestinationID: f.h.config.EventDestination.DestinationID, AuthoritySPKIFingerprint: f.h.config.EventDestination.AuthoritySPKIFingerprint})
			require.NoError(t, err)
			require.NoError(t, spool.BindSessionPolicy(f.h.eventSessionPolicy(session)))
			env := events.Envelope{Timestamp: time.Unix(2, 0).UTC(), EventID: events.DeliveryEventID(f.h.config.HunterID, session, 1), ProducerSessionID: session, EventSequence: 1, UID: "old-flow", NodeID: f.h.config.HunterID, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 123, DestinationPort: 40000}, CaptureScope: events.CaptureScopeFiltered}
			old := events.NewNTPEvent(env)
			old.Version = 4
			old.Mode = 3
			old.Association = events.AssociationRequest
			batch, err := protoadapter.ToProtoBatch(env.NodeID, session, 1, []events.Event{old}, nil, 1)
			require.NoError(t, err)
			stored, err := spool.Enqueue(batch)
			require.NoError(t, err)
			require.True(t, stored.Stored)
			require.NoError(t, spool.Close())
			_, _, done := runFiniteHunter(t, f.h)
			require.NoError(t, finiteHunterResult(t, done))
			snapshot := f.h.eventSpool.CompletionSnapshot()
			require.Equal(t, session, snapshot.ProducerSessionID)
			require.Zero(t, snapshot.Status.PendingRecords)
			require.Greater(t, snapshot.LastBatchSequence, uint64(1))
			first := f.receiver.sink.nextNTP(t)
			require.Equal(t, env.EventID, first.Envelope().EventID)
			for i := 0; i < 2; i++ {
				next := f.receiver.sink.nextNTP(t)
				require.Equal(t, session, next.Envelope().ProducerSessionID)
				require.Greater(t, next.Envelope().EventSequence, uint64(1))
			}
		})
	}
}
func TestFiniteHunterEventsEOFPrecedesExcludedFinalClock(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		t.Run(profile, func(t *testing.T) {
			packets, err := eventfixture.SegmentedHTTP()
			require.NoError(t, err)
			tail := finiteNTPPackets(t)[0]
			tail.Packet.Metadata().Timestamp = packets[2].Packet.Metadata().Timestamp.Add(24 * time.Hour)
			packets = append(packets, tail)
			f := newFiniteEventFixture(t, profile, packets, false, false, false, func(c *Config) { c.BPFFilter = "tcp" })
			_, _, done := runFiniteHunter(t, f.h)
			require.NoError(t, finiteHunterResult(t, done))
			var sawHTTP, sawConn bool
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			for !sawHTTP || !sawConn {
				select {
				case event := <-f.receiver.sink.received:
					require.True(t, event.Envelope().Timestamp.Before(tail.Packet.Metadata().Timestamp))
					switch value := event.(type) {
					case events.HTTPEvent:
						sawHTTP = true
						require.Equal(t, "parity.example.test", value.Host)
					case events.ConnEvent:
						sawConn = true
						require.LessOrEqual(t, value.Duration, 2*time.Second)
					}
				case <-deadline.C:
					t.Fatal("EOF event tail missing")
				}
			}
			snapshot := f.h.eventSpool.CompletionSnapshot()
			require.Equal(t, snapshot.LastBatchSequence, snapshot.RetiredBatchSequence)
		})
	}
}

// The native reader supplies physical availability separately from effective
// replay time. Both an explicit Go-zero EPB and an untimed SPB can display zero,
// but only the EPB may seed timestamp-dependent transaction association.
func finiteEventNGTimes(packets []capture.PacketInfo, missing bool) []byte {
	block := func(kind uint32, body []byte) []byte {
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		result := make([]byte, 8, len(body)+12)
		binary.LittleEndian.PutUint32(result, kind)
		binary.LittleEndian.PutUint32(result[4:], uint32(len(body)+12))
		result = append(result, body...)
		result = binary.LittleEndian.AppendUint32(result, uint32(len(body)+12))
		return result
	}
	section := binary.LittleEndian.AppendUint32(nil, 0x1a2b3c4d)
	section = binary.LittleEndian.AppendUint16(section, 1)
	section = binary.LittleEndian.AppendUint16(section, 0)
	section = binary.LittleEndian.AppendUint64(section, ^uint64(0))
	raw := block(0x0a0d0d0a, section)
	iface := binary.LittleEndian.AppendUint16(nil, uint16(layers.LinkTypeEthernet))
	iface = binary.LittleEndian.AppendUint16(iface, 0)
	iface = binary.LittleEndian.AppendUint32(iface, 65535)
	iface = append(iface, 9, 0, 1, 0, 9, 0, 0, 0, 14, 0, 8, 0)
	offset := int64(-62135596800)
	iface = binary.LittleEndian.AppendUint64(iface, uint64(offset))
	iface = append(iface, 0, 0, 0, 0)
	raw = append(raw, block(1, iface)...)
	for i, packet := range packets {
		data := packet.Packet.Data()
		if i == 0 && missing {
			body := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
			body = append(body, data...)
			raw = append(raw, block(3, body)...)
			continue
		}
		body := binary.LittleEndian.AppendUint32(nil, 0)
		body = binary.LittleEndian.AppendUint32(body, 0)
		body = binary.LittleEndian.AppendUint32(body, uint32(i)*1000000000)
		body = binary.LittleEndian.AppendUint32(body, uint32(len(data)))
		body = binary.LittleEndian.AppendUint32(body, uint32(len(data)))
		body = append(body, data...)
		raw = append(raw, block(6, body)...)
	}
	return raw
}

// Local exact Go-zero values remain native facts; the existing event wire
// validator intentionally cannot represent that sentinel. Completion therefore
// requires acknowledged exact omissions rather than a forged current timestamp.
type finiteEventTimeProbe struct {
	seen, missing, observationKnown bool
	physical, observation           time.Time
}

func (p *finiteEventTimeProbe) ProcessPacket(info capture.PacketInfo) bool {
	if !p.seen {
		p.seen = true
		p.missing = info.Provenance != nil && info.Provenance.Context.TimestampMissing
		p.physical = info.Packet.Metadata().Timestamp
		p.observation, p.observationKnown = info.ObservationTime, info.ObservationTimeKnown
	}
	return true
}
func (*finiteEventTimeProbe) FinishCapture(context.Context) error { return nil }
func TestFiniteHunterEventsSettleUnrepresentableZeroTimeAsExplicitLoss(t *testing.T) {
	for _, profile := range []string{"reliable", "memory_only"} {
		for _, missing := range []bool{false, true} {
			t.Run(profile+map[bool]string{false: "/known-zero", true: "/untimed"}[missing], func(t *testing.T) {
				packets := finiteNTPPackets(t)
				f := newFiniteEventFixture(t, profile, packets, false, false, false)
				f.gate.recordBatches.Store(true)
				require.NoError(t, os.WriteFile(f.path, finiteEventNGTimes(packets, missing), 0600))
				probe := &finiteEventTimeProbe{}
				f.h.SetPacketProcessor(probe)
				_, _, done := runFiniteHunter(t, f.h)
				require.NoError(t, finiteHunterResult(t, done))
				require.True(t, probe.seen)
				require.Equal(t, missing, probe.missing)
				require.True(t, probe.observationKnown)
				require.Equal(t, time.Time{}, probe.physical)
				require.Equal(t, time.Time{}, probe.observation)
				final, known := f.h.captureManager.FinalObservationTime()
				require.True(t, known)
				require.Equal(t, time.Time{}.Add(time.Second), final)
				counters := f.h.statsCollector.ToProto(0)
				require.EqualValues(t, 2, counters.GetPacketsCaptured())
				require.Zero(t, counters.GetPacketsDropped())
				stats := f.h.eventRuntime.Stats()
				require.EqualValues(t, 2, stats.Observed)
				require.Zero(t, stats.Invalid)
				require.Positive(t, stats.Emitted)
				require.Equal(t, stats.Emitted, counters.GetTransportLosses())
				require.Zero(t, counters.GetUnsupportedKindLosses())
				require.Zero(t, counters.GetQueueLosses())
				snapshot := f.h.eventSpool.CompletionSnapshot()
				require.Equal(t, stats.Emitted, snapshot.LastEventSequence)
				require.Equal(t, snapshot.LastBatchSequence, snapshot.RetiredBatchSequence)
				require.Zero(t, snapshot.Status.PendingRecords)
				require.Zero(t, snapshot.Status.PendingLosses)
				f.gate.batchesMu.Lock()
				defer f.gate.batchesMu.Unlock()
				coverage := make(map[uint64]bool, stats.Emitted)
				for _, batch := range f.gate.batches {
					require.Empty(t, batch.GetEvents())
					require.Equal(t, f.h.config.HunterID, batch.GetSourceNodeId())
					for _, loss := range batch.GetStats().GetLosses() {
						require.Equal(t, eventsv1.LossKind_LOSS_KIND_TRANSPORT, loss.GetKind())
						require.Equal(t, batch.GetSourceNodeId(), loss.GetSourceNodeId())
						require.Equal(t, batch.GetProducerSessionId(), loss.GetProducerSessionId())
						var count uint64
						for _, interval := range loss.GetEventSequenceRanges() {
							require.Positive(t, interval.GetFirst())
							require.LessOrEqual(t, interval.GetFirst(), interval.GetLast())
							require.LessOrEqual(t, interval.GetLast(), stats.Emitted)
							for sequence := interval.GetFirst(); sequence <= interval.GetLast(); sequence++ {
								require.False(t, coverage[sequence])
								coverage[sequence] = true
								count++
							}
						}
						require.Equal(t, count, loss.GetCount())
					}
				}
				require.Len(t, coverage, int(stats.Emitted))
				select {
				case event := <-f.receiver.sink.received:
					t.Fatalf("unrepresentable zero-origin flow was relabeled into wire output: %+v", event)
				default:
				}
			})
		}
	}
}
