//go:build all

package hunter

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// This route changes only TCP availability. TLS, registration, destination
// authentication, signed custody and output all terminate at the real processor.
type rawDestinationTCPRoute struct {
	listener    net.Listener
	target      string
	available   atomic.Bool
	attempts    atomic.Uint64
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.Mutex
	closed      bool
	connections map[net.Conn]struct{}
	workers     sync.WaitGroup
}

func newRawDestinationTCPRoute(t *testing.T, target string, available bool) *rawDestinationTCPRoute {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	r := &rawDestinationTCPRoute{listener: listener, target: target, ctx: ctx, cancel: cancel, connections: make(map[net.Conn]struct{})}
	r.available.Store(available)
	r.workers.Add(1)
	go func() {
		defer r.workers.Done()
		for {
			incoming, err := listener.Accept()
			if err != nil {
				return // Closing the owned listener terminates this test route.
			}
			r.attempts.Add(1)
			if !r.available.Load() {
				if err := incoming.Close(); err != nil {
					t.Errorf("close unavailable route connection: %v", err)
				}
				continue
			}
			r.workers.Add(1)
			go r.proxy(incoming)
		}
	}()
	t.Cleanup(func() {
		r.mu.Lock()
		r.closed = true
		r.cancel()
		err := listener.Close()
		for connection := range r.connections {
			_ = connection.Close() // Expected shutdown races the proxy's close.
		}
		r.mu.Unlock()
		if !errors.Is(err, net.ErrClosed) {
			require.NoError(t, err)
		}
		r.workers.Wait()
	})
	return r
}

func (r *rawDestinationTCPRoute) proxy(incoming net.Conn) {
	defer r.workers.Done()
	defer incoming.Close()
	outgoing, err := (&net.Dialer{}).DialContext(r.ctx, "tcp", r.target)
	if err != nil {
		return
	}
	defer outgoing.Close()
	r.mu.Lock()
	if r.closed || !r.available.Load() {
		r.mu.Unlock()
		return
	}
	r.connections[incoming] = struct{}{}
	r.connections[outgoing] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.connections, incoming)
		delete(r.connections, outgoing)
		r.mu.Unlock()
	}()
	joined := make(chan struct{})
	go func() {
		_, _ = io.Copy(outgoing, incoming) // EOF/fault is the route's test input.
		_ = outgoing.Close()
		close(joined)
	}()
	_, _ = io.Copy(incoming, outgoing)
	_ = incoming.Close()
	<-joined
}

func (r *rawDestinationTCPRoute) fail() {
	r.available.Store(false)
	r.mu.Lock()
	defer r.mu.Unlock()
	for connection := range r.connections {
		_ = connection.Close() // Deliberately sever active transport, not custody.
	}
}

type rawFailoverNativeProcessor struct {
	protocolPassTestProcessor
	packets  atomic.Uint64
	owner    *Hunter
	failures chan error
}

func (p *rawFailoverNativeProcessor) ProcessPacket(packet capture.PacketInfo) bool {
	p.packets.Add(1)
	matched, ids, proof := p.owner.applicationFilter.MatchPacketWithSelectionProof(packet.Packet)
	if matched {
		err := p.owner.ForwardPacketInfoWithSelectionChecks(packet, protocolmeta.Enrich(packet.Packet, nil, false), ids, nil, nil, nil, nil, &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)})
		if err != nil {
			p.failures <- err
		}
	}
	return false // The native callback, including its immutable proof, owns output.
}

func waitRawDestinationRoute(t *testing.T, h *Hunter, route *rawDestinationTCPRoute, failovers uint64) {
	t.Helper()
	require.Eventually(t, func() bool {
		selection := h.statsCollector.ToProto(0).GetProcessorSelection()
		return selection.GetState() == "connected" && selection.GetActiveEndpoint() == route.listener.Addr().String() && selection.GetFailoverCount() == failovers
	}, 10*time.Second, time.Millisecond)
}

func TestRawDestinationActualFailoverRestartPreservesBlockedCustodyAndNativeLifetime(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	receiverStore := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "receiver", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxSessions: 4, MaxRecords: 16, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(receiverStore))
	output := filepath.Join(t.TempDir(), "received.pcap")
	receiver := startFailoverProcessor(t, processor.Config{
		ProcessorID: "receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "filters", "filters.yaml"), WriteFile: output,
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
		PacketCustody: processor.PacketCustodyConfig{Enabled: true, Store: receiverStore, AuthorityID: "receiver", SigningCertificate: certificate, SigningKey: key},
	}, pair, roots)
	primary := newRawDestinationTCPRoute(t, receiver.address, false)
	backup := newRawDestinationTCPRoute(t, receiver.address, true)
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16, MaxAge: time.Hour}}
	spoolConfig, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spoolConfig))
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	first := offlineRawPacket(t, 1)
	stored, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: first.Packet.Data(), TimestampNs: first.Packet.Metadata().Timestamp.UnixNano(), LinkType: uint32(first.LinkType), CaptureLength: uint32(len(first.Packet.Data())), OriginalLength: uint32(len(first.Packet.Data())), InterfaceName: first.Interface, Metadata: protocolmeta.Enrich(first.Packet, nil, false)}}})
	require.NoError(t, err)
	original := proto.Clone(stored.Batch).(*data.PacketBatch)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	identity, blocked := spool.Identity(), spool.Status().DestinationAccess
	require.NoError(t, spool.Close())
	config := Config{
		HunterID: "edge", Processors: []failover.Endpoint{{Address: primary.listener.Addr().String()}, {Address: backup.listener.Addr().String()}},
		Failover:   failover.Config{AttemptTimeout: time.Second, ReconnectAttempts: 0, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond},
		BufferSize: 16, BatchSize: 1, BatchTimeout: 10 * time.Millisecond, NoFilterPolicy: "allow", Packets: delivery,
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, SupportedFilterTypes: []string{"bpf", "ip_address"},
	}
	var factories, starts, captures, closes atomic.Int32
	var matcherInstalled atomic.Bool
	provider := emptyPathCaptureInterfaces(t)
	config.CaptureInterfaces = func() []pcaptypes.PcapInterface { captures.Add(1); return provider() }
	start := func(config Config) (*Hunter, func(), *rawFailoverNativeProcessor) {
		h, err := New(config)
		require.NoError(t, err)
		require.NoError(t, h.filterManager.SetInitialFilters(nil))
		native := &rawFailoverNativeProcessor{owner: h, failures: make(chan error, 8)}
		require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(_ context.Context, h *Hunter) (CaptureProtocolPass, error) {
			factories.Add(1)
			return CaptureProtocolPass{Processor: native, Start: func() {
				matcherInstalled.Store(native.filter != nil && native.filter == h.applicationFilter)
				starts.Add(1)
			}, Close: func() error { closes.Add(1); return nil }}, nil
		}))
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- h.Start(ctx) }()
		stop := sync.OnceFunc(func() {
			before := h.packetSpool.Status()
			blockedPending := before.DestinationAccess.Mode == destinationaccess.Blocked && (before.PendingRecords != 0 || before.PendingLosses != 0)
			cancel()
			select {
			case err := <-done:
				if blockedPending {
					require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
					var outcome *huntershutdown.Error
					require.ErrorAs(t, err, &outcome)
					require.True(t, outcome.OwnerJoined)
					require.ErrorIs(t, err, context.Canceled)
					require.NoError(t, h.terminalError())
					after := h.packetSpool.Status()
					require.Equal(t, before.Identity, after.Identity)
					require.Equal(t, before.LastSequence, after.LastSequence)
					require.Equal(t, before.AckedSequence, after.AckedSequence)
					require.Equal(t, before.DestinationAccess, after.DestinationAccess)
					require.Equal(t, before.PendingRecords, after.PendingRecords)
					require.Equal(t, before.PendingLosses, after.PendingLosses)
					require.Equal(t, before.LogicalBytes, after.LogicalBytes)
				} else {
					require.NoError(t, err)
				}
			case <-time.After(10 * time.Second):
				t.Error("raw destination hunter did not join")
			}
			require.NoError(t, h.Close())
		})
		t.Cleanup(stop)
		return h, stop, native
	}
	// A real grant on a reachable backup does not clear an omitted saved block.
	h, stop, _ := start(config)
	waitRawDestinationRoute(t, h, backup, 0)
	require.Equal(t, identity, h.packetSpool.Identity())
	require.Equal(t, blocked, h.packetSpool.Status().DestinationAccess)
	retained, err := h.packetSpool.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 1)
	require.True(t, proto.Equal(original, retained[0]))
	require.Nil(t, h.reliablePacketProducer())
	require.False(t, h.packetProductionPrepared.Load())
	require.Zero(t, factories.Load())
	require.Zero(t, captures.Load())
	require.Zero(t, receiver.p.GetStats().TotalPacketsReceived)
	stop()
	require.Zero(t, receiver.p.GetStats().TotalPacketsReceived, "joined blocked sender must never have delivered the retained record")
	spool, err = packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.Equal(t, identity, spool.Identity())
	require.Equal(t, blocked, spool.Status().DestinationAccess)
	retained, err = spool.BatchesAfter(0, 2)
	require.NoError(t, err)
	require.Len(t, retained, 1)
	require.True(t, proto.Equal(original, retained[0]))
	require.Zero(t, spool.Status().AckedSequence)
	require.NoError(t, spool.Close())

	// Explicit enable targets precisely the saved state after a process restart.
	config.PacketDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	h, stop, native := start(config)
	waitRawDestinationRoute(t, h, backup, 0)
	waitCustody := func(sequence uint64) {
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			// The durable ACK can be visible before the receipt owner updates
			// forwarding counters. Its snapshot waits for both publications.
			state, delivery := h.packetDelivery.SnapshotWithSpool()
			assert.Equal(c, sequence, state.AckedSequence, "native=%d matched=%d dropped=%d last=%d pending=%d terminal=%v", native.packets.Load(), h.statsCollector.GetMatched(), h.statsCollector.GetDropped(), state.LastSequence, state.PendingRecords, h.terminalError())
			assert.Zero(c, state.PendingRecords)
			assert.Equal(c, sequence, delivery.AcknowledgedPacketProducts)
			assert.Equal(c, sequence, receiver.p.GetStats().TotalPacketsReceived)
		}, 10*time.Second, time.Millisecond)
	}
	waitCustody(1)
	require.Eventually(t, func() bool { return captures.Load() == 1 && h.captureManager.ActiveCaptureEpoch() != "" }, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 1, factories.Load())
	require.EqualValues(t, 1, starts.Load())
	require.True(t, matcherInstalled.Load())
	require.Equal(t, identity, h.packetSpool.Identity())
	require.Equal(t, blocked.Generation, h.packetSpool.Status().DestinationAccess.Generation)
	require.Equal(t, destinationaccess.Enabled, h.packetSpool.Status().DestinationAccess.Mode)
	producer, matcher, captureEpoch := h.reliablePacketProducer(), h.applicationFilter, h.captureManager.ActiveCaptureEpoch()
	require.NotNil(t, producer)

	// Recovering the preferred route must not replace a healthy backup route.
	primary.available.Store(true)
	attempts := primary.attempts.Load()
	second := offlineRawPacket(t, 2)
	require.True(t, native.filter.MatchPacket(second.Packet), "the production matcher must select the generated original")
	require.True(t, h.captureManager.GetPacketBuffer().Send(second))
	waitCustody(2)
	waitRawDestinationRoute(t, h, backup, 0)
	require.Equal(t, attempts, primary.attempts.Load())

	// Losing the active transport reconnects to the same logical receiver; it
	// must not reconstruct native owners, reopen capture, or mint a new identity.
	backup.fail()
	waitRawDestinationRoute(t, h, primary, 1)
	third := offlineRawPacket(t, 3)
	require.True(t, h.captureManager.GetPacketBuffer().Send(third))
	waitCustody(3)
	require.Same(t, producer, h.reliablePacketProducer())
	require.Same(t, matcher, h.applicationFilter)
	require.Equal(t, captureEpoch, h.captureManager.ActiveCaptureEpoch())
	require.Equal(t, identity, h.packetSpool.Identity())
	require.EqualValues(t, 1, factories.Load())
	require.EqualValues(t, 1, starts.Load())
	require.EqualValues(t, 1, captures.Load())
	require.EqualValues(t, 2, native.packets.Load())
	require.EqualValues(t, 3, h.statsCollector.GetForwarded())
	require.Zero(t, h.packetSpool.Status().DroppedRecords)
	require.Zero(t, h.packetSpool.Status().PendingLosses)

	// Invoke the same owner-CAS and admission callback used after a verified
	// rejection. This is a deliberate publication seam, not a synthetic claim
	// that the real processor has a destination-permission registry.
	require.NoError(t, h.packetSpool.BlockDestinationForIdentityWithAdmission(identity, destinationaccess.ReasonPermissionDenied, h.closePacketDestinationProduction))
	reblocked := h.packetSpool.Status().DestinationAccess
	require.NoError(t, reblocked.Validate())
	require.NotEqual(t, blocked.Generation, reblocked.Generation, "a later block owns a fresh opaque generation")
	backup.available.Store(true)
	primary.fail()
	waitRawDestinationRoute(t, h, backup, 2)
	// Connection readiness follows another real fresh grant, but the original
	// startup enable target cannot authorize this later block generation.
	require.Equal(t, reblocked, h.packetSpool.Status().DestinationAccess)
	require.False(t, h.packetDestinationProductionAllowed())
	require.False(t, h.captureReadyForStatus())
	require.Eventually(t, func() bool { return !h.captureManager.CaptureActive() }, time.Second, time.Millisecond)
	require.NoError(t, h.ctx.Err())
	require.False(t, h.hasTerminalFault())
	require.True(t, h.captureManager.GetPacketBuffer().Send(offlineRawPacket(t, 4)))
	drainCtx, cancelDrain := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelDrain()
	require.NoError(t, h.captureManager.GetPacketBuffer().Drain(drainCtx), "refused input must finish before inspecting negative effects")
	require.EqualValues(t, 2, native.packets.Load(), "reblocked input must not invoke the native owner")
	require.EqualValues(t, 3, h.packetSpool.Status().LastSequence, "reconnect cannot allocate another producer identity or sequence")
	require.EqualValues(t, 1, factories.Load())
	require.EqualValues(t, 1, starts.Load())
	require.EqualValues(t, 1, captures.Load())
	require.Same(t, producer, h.reliablePacketProducer())
	stop()
	require.EqualValues(t, 3, receiver.p.GetStats().TotalPacketsReceived)
	require.EqualValues(t, 3, h.statsCollector.GetForwarded())
	require.EqualValues(t, 1, closes.Load())
	select {
	case err := <-native.failures:
		t.Fatalf("native callback failed: %v", err)
	default:
	}
	receiver.stop()

	// Reopen durable sender metadata after transport and owner shutdown. Output
	// comes from the real receiver, in the original capture order and timestamps.
	reopened, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.Equal(t, identity, reopened.Identity())
	require.EqualValues(t, 3, reopened.Status().AckedSequence)
	require.Zero(t, reopened.Status().PendingRecords)
	require.Equal(t, reblocked, reopened.Status().DestinationAccess)
	require.EqualValues(t, 3, reopened.Status().LastSequence)
	require.NoError(t, reopened.Close())
	file, err := os.Open(output)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	for _, packet := range []capture.PacketInfo{first, second, third} {
		got, info, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, packet.Packet.Data(), got)
		require.Equal(t, packet.Packet.Metadata().Timestamp.UnixNano(), info.Timestamp.UnixNano())
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
