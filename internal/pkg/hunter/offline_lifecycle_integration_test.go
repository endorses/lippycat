//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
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
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

type finiteReceiptGate struct {
	grpc.ServerStream
	block                bool
	entered              chan struct{}
	once                 *sync.Once
	heartbeat            *finiteHeartbeatControl
	rawControl           func(grpc.ServerStream, *data.ReliablePacketControl) error
	beforeFilterSnapshot func()
	fixture              *finiteHunterFixture
	lastBatch            *data.ReliablePacketMessage
}

type finiteHeartbeatControl struct {
	block      bool
	settled    func() bool
	entered    chan struct{}
	release    chan struct{}
	once       sync.Once
	retired    chan struct{}
	retireOnce sync.Once
}

type finiteStatusOptions struct {
	block                bool
	sendTimeout          time.Duration
	passes               *uint32
	rawControl           func(grpc.ServerStream, *data.ReliablePacketControl) error
	beforeFilterSnapshot func()
}

func (s finiteReceiptGate) RecvMsg(message any) error {
	if err := s.ServerStream.RecvMsg(message); err != nil {
		return err
	}
	if raw, ok := message.(*data.ReliablePacketMessage); ok && raw.Batch != nil && s.lastBatch != nil {
		proto.Reset(s.lastBatch)
		proto.Merge(s.lastBatch, raw)
	}
	return nil
}

func (s finiteReceiptGate) SendMsg(message any) error {
	if snapshot, ok := message.(*management.FilterUpdate); ok && snapshot.Snapshot && s.beforeFilterSnapshot != nil {
		s.beforeFilterSnapshot()
	}
	if c, ok := message.(*data.ReliablePacketControl); ok && s.fixture != nil && c.Receipt != nil && c.Receipt.Sequence > 0 && s.lastBatch != nil && s.lastBatch.Batch != nil && c.Receipt.Sequence == s.lastBatch.Batch.Sequence {
		s.fixture.receivedMu.Lock()
		duplicate := false
		for _, accepted := range s.fixture.received {
			if proto.Equal(accepted.Identity, s.lastBatch.Identity) && accepted.Batch.Sequence == s.lastBatch.Batch.Sequence {
				duplicate = true
				break
			}
		}
		if !duplicate {
			s.fixture.received = append(s.fixture.received, packetreceipt.Pending{Identity: proto.Clone(s.lastBatch.Identity).(*data.RawPacketIdentity), Batch: proto.Clone(s.lastBatch.Batch).(*data.PacketBatch)})
		}
		s.fixture.receivedMu.Unlock()
	}

	if control, ok := message.(*data.ReliablePacketControl); ok && s.rawControl != nil {
		if err := s.rawControl(s.ServerStream, control); err != nil {
			return err
		}
	}
	if _, ok := message.(*management.ProcessorHeartbeat); ok && s.heartbeat.block && s.heartbeat.settled() {
		s.heartbeat.once.Do(func() { close(s.heartbeat.entered) })
		select {
		case <-s.heartbeat.release:
		case <-s.Context().Done():
			return s.Context().Err()
		}
	}
	if control, ok := message.(*data.ReliablePacketControl); ok && control.Receipt != nil && control.Receipt.Sequence > 0 && s.block {
		s.once.Do(func() { close(s.entered) })
		<-s.Context().Done()
		return s.Context().Err()
	}
	return s.ServerStream.SendMsg(message)
}

type finiteHunterFixture struct {
	hunter         *Hunter
	config         Config
	store          packetreceipt.StoreConfig
	receiptBlocked chan struct{}
	closeReceiver  func()
	receiver       *processor.Processor
	heartbeat      *finiteHeartbeatControl
	registrations  atomic.Uint32
	receivedMu     sync.Mutex
	received       []packetreceipt.Pending
}

func newFiniteHunterFixture(t *testing.T, corrupt, blockReceipt bool, filter *management.Filter, options ...finiteStatusOptions) *finiteHunterFixture {
	t.Helper()
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	path := filepath.Join(t.TempDir(), "finite.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i := byte(1); i <= 3; i++ {
		info := offlineRawPacket(t, i)
		require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
	}
	if corrupt {
		for _, value := range []uint32{1700000001, 0, 64, 64} {
			require.NoError(t, binary.Write(file, binary.LittleEndian, value))
		}
		_, err = file.Write([]byte{1, 2})
		require.NoError(t, err)
	}
	require.NoError(t, file.Close())
	f := &finiteHunterFixture{receiptBlocked: make(chan struct{})}
	var statusOptions finiteStatusOptions
	if len(options) != 0 {
		statusOptions = options[0]
	}
	f.heartbeat = &finiteHeartbeatControl{block: statusOptions.block, entered: make(chan struct{}), release: make(chan struct{}), retired: make(chan struct{})}
	f.store = packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "receiver", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 16384, MaxSessions: 4, MaxRecords: 16, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(f.store))
	receiver, err := processor.New(processor.Config{ProcessorID: "receiver", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "filters", "filters.yaml"), TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, PacketCustody: processor.PacketCustodyConfig{Enabled: true, Store: f.store, AuthorityID: "receiver", SigningCertificate: certificate, SigningKey: key}})
	require.NoError(t, err)
	f.receiver = receiver
	if filter != nil {
		result, err := receiver.UpdateFilter(t.Context(), filter)
		require.NoError(t, err)
		require.True(t, result.Success)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var gateOnce sync.Once
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})), grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if info.FullMethod == management.ManagementService_RegisterHunter_FullMethodName {
			f.registrations.Add(1)
		}
		return handler(ctx, request)
	}), grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == management.ManagementService_Heartbeat_FullMethodName {
			defer f.heartbeat.retireOnce.Do(func() { close(f.heartbeat.retired) })
		}
		return handler(srv, &finiteReceiptGate{ServerStream: stream, block: blockReceipt, entered: f.receiptBlocked, once: &gateOnce, heartbeat: f.heartbeat, rawControl: statusOptions.rawControl, beforeFilterSnapshot: statusOptions.beforeFilterSnapshot, fixture: f, lastBatch: &data.ReliablePacketMessage{}})
	}))
	management.RegisterManagementServiceServer(server, receiver)
	data.RegisterReliablePacketServiceServer(server, receiver)
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	receiverCtx, stopReceiver := context.WithCancel(t.Context())
	receiverDone := make(chan error, 1)
	go func() { receiverDone <- receiver.Start(receiverCtx) }()
	require.Eventually(t, func() bool { return receiver.ListenAddr() != "" }, time.Second, time.Millisecond)

	f.closeReceiver = sync.OnceFunc(func() {
		stopReceiver()
		require.NoError(t, <-receiverDone)
		server.Stop()
		err := <-serverDone
		if !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
		require.NoError(t, receiver.Shutdown())
	})
	t.Cleanup(f.closeReceiver)
	delivery := packetforwarding.Config{DeliveryProfile: "reliable", AckScope: "receiver", DestinationID: "receiver", TrustedCert: certificate, Spool: packetforwarding.SpoolConfig{Directory: filepath.Join(t.TempDir(), "origin"), Protection: "private", MaxBytes: 1 << 20, MaxRecords: 16}}
	spool, err := delivery.SpoolConfig("edge")
	require.NoError(t, err)
	require.NoError(t, packetspool.Initialize(spool))
	f.config = Config{OfflineFiles: []string{path}, HunterID: "edge", Processors: []failover.Endpoint{{Address: listener.Addr().String()}}, Failover: failover.Config{AttemptTimeout: time.Second, RetryInitial: 10 * time.Millisecond, RetryMax: 20 * time.Millisecond}, BufferSize: 8, BatchSize: 100, BatchTimeout: time.Hour, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow", Packets: delivery}
	f.config.SendTimeout = statusOptions.sendTimeout
	f.config.OfflinePasses = statusOptions.passes
	f.hunter, err = New(f.config)
	require.NoError(t, err)
	f.heartbeat.settled = f.hunter.finiteCaptureCompleted.Load
	t.Cleanup(func() { require.NoError(t, f.hunter.Close()) })
	return f
}
func runFiniteHunter(t *testing.T, h *Hunter) (context.Context, context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("finite hunter cleanup did not join")
		}
	})
	return ctx, cancel, done
}
func finiteHunterResult(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("finite Hunter.Start did not join")
		return context.DeadlineExceeded
	}
}

// finiteHunterCustody returns authenticated accepted batches observed at the
// receiver boundary. The real processing runner now consumes its durable queue
// before a retirement receipt can be emitted; Pending is no longer an archive.
func finiteHunterCustody(t *testing.T, f *finiteHunterFixture) []packetreceipt.Pending {
	t.Helper()
	f.closeReceiver()
	f.receivedMu.Lock()
	defer f.receivedMu.Unlock()
	return append([]packetreceipt.Pending(nil), f.received...)
}

func TestFiniteHunterStartDrainsFinalPartialBatchAndReceipt(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean EOF", true: "accepted prefix before corruption"}[corrupt], func(t *testing.T) {
			f := newFiniteHunterFixture(t, corrupt, false, nil)
			ctx, _, done := runFiniteHunter(t, f.hunter)
			err := finiteHunterResult(t, done)
			if corrupt {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				require.NotErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, ctx.Err(), "finite completion needs no caller cancellation")
			status := f.hunter.packetSpool.Status()
			require.EqualValues(t, 1, status.LastSequence, "final partial batch seals despite hour-long timeout")
			require.EqualValues(t, 1, status.AckedSequence)
			require.Zero(t, status.PendingRecords)
			require.Zero(t, status.PendingLosses)
			require.EqualValues(t, 3, f.hunter.statsCollector.GetCaptured())
			assertFiniteRemoteStatus(t, f, corrupt)
			pending := finiteHunterCustody(t, f)
			require.Len(t, pending, 1)
			require.Len(t, pending[0].Batch.Packets, 3)
			for i, packet := range pending[0].Batch.Packets {
				require.Equal(t, offlineRawPacket(t, byte(i+1)).Packet.Data(), packet.Data)
			}
		})
	}
}

// Inspect the actual processor consumer surfaces before shutting its owner down.
func assertFiniteRemoteStatus(t *testing.T, f *finiteHunterFixture, corrupt bool) {
	t.Helper()
	want := management.HunterStatus_STATUS_STOPPING
	wantJSON := "stopping"
	if corrupt {
		want = management.HunterStatus_STATUS_ERROR
		wantJSON = "error"
	}
	status, err := f.receiver.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	require.Len(t, status.Hunters, 1)
	source := status.Hunters[0]
	require.Equal(t, want, source.Status)
	require.NotNil(t, source.SourceStatsReported)
	require.True(t, source.GetSourceStatsReported())
	require.EqualValues(t, 3, source.GetStats().GetPacketsCaptured())
	require.NotNil(t, source.GetStats().GetRawPackets())
	require.EqualValues(t, 1, source.Stats.RawPackets.AckedSequence)
	require.Zero(t, source.Stats.RawPackets.QueuedRecords)
	checkDelivery := func(delivery *management.RawPacketDeliveryCounters) {
		t.Helper()
		require.NotNil(t, delivery)
		require.Len(t, delivery.Epoch, 32, "counter epoch is a process-local 128-bit token")
		require.EqualValues(t, 1, delivery.BatchSendAttempts)
		require.EqualValues(t, 3, delivery.PacketProductSendAttempts)
		require.EqualValues(t, 1, delivery.AcknowledgedBatches)
		require.EqualValues(t, 3, delivery.AcknowledgedPacketProducts)
		require.Zero(t, delivery.RepeatBatchSendAttempts)
		require.Zero(t, delivery.RepeatPacketProductSendAttempts)
		require.Zero(t, delivery.UnclassifiedBatchSendAttempts)
		require.Zero(t, delivery.UnclassifiedPacketProductSendAttempts)
		require.Zero(t, delivery.LossSendAttempts)
		require.False(t, delivery.Saturated)
	}
	checkDelivery(source.Stats.RawPackets.Delivery)
	encoded, err := statusclient.HunterToJSON(source, false)
	require.NoError(t, err)
	var diagnostic statusclient.HunterJSON
	require.NoError(t, json.Unmarshal(encoded, &diagnostic))
	require.Equal(t, wantJSON, diagnostic.Status)
	require.NotNil(t, diagnostic.SourceStatsReported)
	require.True(t, *diagnostic.SourceStatsReported)
	require.EqualValues(t, 3, diagnostic.Stats.PacketsCaptured)
	checkDelivery(diagnostic.Stats.RawPackets.Delivery)
	topology, err := f.receiver.GetTopology(t.Context(), &management.TopologyRequest{})
	require.NoError(t, err)
	require.Len(t, topology.GetProcessor().GetHunters(), 1)
	require.Equal(t, want, topology.Processor.Hunters[0].Status)
	require.True(t, topology.Processor.Hunters[0].GetSourceStatsReported())
	require.EqualValues(t, 3, topology.Processor.Hunters[0].GetStats().GetPacketsCaptured())
	checkDelivery(topology.Processor.Hunters[0].GetStats().GetRawPackets().GetDelivery())
}

func TestFiniteHunterWaitsForFinalStatusAcknowledgement(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean", true: "source failure"}[corrupt], func(t *testing.T) {
			f := newFiniteHunterFixture(t, corrupt, false, nil, finiteStatusOptions{block: true})
			_, _, done := runFiniteHunter(t, f.hunter)
			release := sync.OnceFunc(func() { close(f.heartbeat.release) })
			defer release()
			select {
			case <-f.heartbeat.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("final heartbeat was not applied")
			}
			require.True(t, f.hunter.finiteCaptureCompleted.Load())
			require.EqualValues(t, 1, f.hunter.packetSpool.Status().AckedSequence)
			assertFiniteRemoteStatus(t, f, corrupt)
			select {
			case err := <-done:
				t.Fatalf("finite source returned before final status acknowledgment: %v", err)
			default:
			}
			release()
			err := finiteHunterResult(t, done)
			if corrupt {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestFiniteHunterFinalStatusFailurePreservesSourceCauseAndCustody(t *testing.T) {
	for _, cancelCaller := range []bool{false, true} {
		t.Run(map[bool]string{false: "configured send deadline", true: "caller cancellation"}[cancelCaller], func(t *testing.T) {
			f := newFiniteHunterFixture(t, true, false, nil, finiteStatusOptions{block: true, sendTimeout: time.Second})
			ctx, cancel, done := runFiniteHunter(t, f.hunter)
			select {
			case <-f.heartbeat.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("final heartbeat was not applied")
			}
			if cancelCaller {
				cancel()
			}
			err := finiteHunterResult(t, done)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.ErrorContains(t, err, "publish final finite capture status")
			if cancelCaller {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.ErrorIs(t, err, context.DeadlineExceeded)
				require.NoError(t, ctx.Err(), "management budget does not cancel the caller")
			}
			require.EqualValues(t, 1, f.hunter.packetSpool.Status().AckedSequence)
			require.Zero(t, f.hunter.packetSpool.Status().PendingRecords)
			assertFiniteRemoteStatus(t, f, true)
		})
	}
}
func TestFiniteHunterCancellationWhileReceiptBlockedKeepsDurableTail(t *testing.T) {
	f := newFiniteHunterFixture(t, false, true, nil)
	_, cancel, done := runFiniteHunter(t, f.hunter)
	select {
	case <-f.receiptBlocked:
	case <-time.After(10 * time.Second):
		t.Fatal("receiver did not reach blocked committed receipt")
	}
	select {
	case err := <-done:
		t.Fatalf("hunter finished without custody receipt: %v", err)
	default:
	}
	cancel()
	require.ErrorIs(t, finiteHunterResult(t, done), context.Canceled)
	require.EqualValues(t, 1, f.hunter.packetSpool.Status().PendingRecords)
	require.NoError(t, f.hunter.Close())
	cfg, err := f.config.Packets.SpoolConfig("edge")
	require.NoError(t, err)
	reopened, err := packetspool.Open(cfg)
	require.NoError(t, err)
	require.EqualValues(t, 1, reopened.Status().PendingRecords)
	require.Zero(t, reopened.Status().AckedSequence)
	require.NoError(t, reopened.Close())
	pending := finiteHunterCustody(t, f)
	require.Len(t, pending, 1, "receiver committed before receipt was withheld")
}
func TestFiniteHunterInitialProcessorBPFAppliesBeforeFirstRecord(t *testing.T) {
	f := newFiniteHunterFixture(t, false, false, &management.Filter{Id: "initial-bpf", Type: management.FilterType_FILTER_BPF, Pattern: "udp[8] = 2", Enabled: true})
	_, _, done := runFiniteHunter(t, f.hunter)
	require.NoError(t, finiteHunterResult(t, done))
	require.EqualValues(t, 3, f.hunter.statsCollector.GetCaptured(), "original reads precede BPF admission")
	pending := finiteHunterCustody(t, f)
	require.Len(t, pending, 1)
	require.Len(t, pending[0].Batch.Packets, 1)
	require.Equal(t, offlineRawPacket(t, 2).Packet.Data(), pending[0].Batch.Packets[0].Data)
}

// finiteEOFOutput consumes raw originals and emits only its last retained record
// at EOF. A false ProcessPacket result means handled without raw forwarding.
type finiteEOFOutput struct {
	hunter    *Hunter
	last      capture.PacketInfo
	selection *pipeline.LocalSelectionProof
	filterIDs []string
	entered   chan struct{}
	release   chan struct{}
}

func (p *finiteEOFOutput) ProcessPacket(info capture.PacketInfo) bool {
	p.last = info
	_, ids, proof := p.hunter.applicationFilter.MatchPacketWithSelectionProof(info.Packet)
	p.filterIDs = ids
	p.selection = (&pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(proof)}).Clone()
	return false
}
func (p *finiteEOFOutput) FinishCapture(ctx context.Context) error {
	close(p.entered)
	select {
	case <-p.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return p.hunter.ForwardPacketInfoWithLocalSelection(p.last, nil, p.filterIDs, nil, nil, nil, p.selection)
}

func TestFiniteHunterWaitsForEOFFinisherLastOutputAndReceipt(t *testing.T) {
	f := newFiniteHunterFixture(t, false, false, nil)
	finalizer := &finiteEOFOutput{hunter: f.hunter, entered: make(chan struct{}), release: make(chan struct{})}
	f.hunter.SetPacketProcessor(finalizer)
	ctx, _, done := runFiniteHunter(t, f.hunter)
	release := sync.OnceFunc(func() { close(finalizer.release) })
	defer release()
	select {
	case <-finalizer.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("finite EOF finalizer was not reached")
	}
	completion := f.hunter.captureManager.Completion()
	require.NotNil(t, completion)
	require.NoError(t, completion.Wait(t.Context()), "source readers have joined while protocol output is still pending")
	require.NotEmpty(t, f.hunter.captureManager.ActiveCaptureEpoch(), "queued originals retain capture identity through EOF drain")
	require.False(t, f.hunter.captureReadyForStatus(), "exhausted input is no longer an active ready source")
	require.False(t, f.hunter.finiteCaptureCompleted.Load(), "pending final protocol output is not settled custody")
	publication, stopPublication := context.WithTimeout(t.Context(), time.Second)
	defer stopPublication()
	require.NoError(t, f.hunter.connectionManager.PublishHeartbeat(publication))
	remote, err := f.receiver.GetHunterStatus(t.Context(), &management.StatusRequest{HunterId: "edge"})
	require.NoError(t, err)
	require.Len(t, remote.Hunters, 1)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, remote.Hunters[0].Status, "an exhausted source remains degraded while its finalizer owns accepted output")
	require.True(t, remote.Hunters[0].GetSourceStatsReported())
	require.EqualValues(t, 3, remote.Hunters[0].GetStats().GetPacketsCaptured())
	require.Zero(t, remote.Hunters[0].GetStats().GetRawPackets().GetAckedSequence())
	require.NoError(t, ctx.Err())
	require.Zero(t, f.hunter.packetSpool.Status().LastSequence, "consumed raw inputs must not bypass the EOF finalizer")
	select {
	case <-f.hunter.packetProducer.ProductionDone():
		t.Fatal("producer completed before last protocol output")
	default:
	}
	select {
	case err := <-done:
		t.Fatalf("Hunter.Start returned before EOF protocol output: %v", err)
	default:
	}
	release()
	require.NoError(t, finiteHunterResult(t, done))
	require.NoError(t, ctx.Err(), "normal EOF drains without caller cancellation")
	require.EqualValues(t, 1, f.hunter.packetSpool.Status().AckedSequence)
	pending := finiteHunterCustody(t, f)
	require.Len(t, pending, 1)
	require.Len(t, pending[0].Batch.Packets, 1)
	require.Equal(t, offlineRawPacket(t, 3).Packet.Data(), pending[0].Batch.Packets[0].Data, "only the finalizer's last retained original reached custody")
	require.EqualValues(t, 3, f.hunter.statsCollector.GetCaptured())
}
