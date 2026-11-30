//go:build all

package hunter

import (
	"context"
	"encoding/binary"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/broadcast"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type protocolSpoolReceiver struct {
	client     eventsv1.EventServiceClient
	dispatcher *events.Dispatcher
	delivered  *broadcast.Subscription
}

func newProtocolSpoolReceiver(t *testing.T) protocolSpoolReceiver {
	t.Helper()
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128})
	require.NoError(t, err)
	broadcaster := broadcast.New()
	require.NoError(t, dispatcher.Register(broadcaster))
	require.NoError(t, dispatcher.Start(t.Context()))
	t.Cleanup(func() { require.NoError(t, dispatcher.Close(context.Background())) })
	delivered, err := broadcaster.Subscribe(broadcast.Options{QueueSize: 128})
	require.NoError(t, err)
	t.Cleanup(delivered.Close)
	service, err := processor.NewEventService(broadcaster, processor.EventSubscriptionPolicy{}, processor.EventIngressPolicy{Dispatcher: dispatcher, Profile: "memory_only"})
	require.NoError(t, err)
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	eventsv1.RegisterEventServiceServer(server, service)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	conn, err := grpc.NewClient("passthrough:///protocol-spool", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return protocolSpoolReceiver{client: eventsv1.NewEventServiceClient(conn), dispatcher: dispatcher, delivered: delivered}
}

func (r protocolSpoolReceiver) observe(t *testing.T, policy *eventconfig.Config, spoolDir string, kinds []eventsv1.EventKind, inputs []capture.PacketInfo, checkSpool func(*Hunter), elapsed ...time.Duration) ([]events.Event, string) {
	t.Helper()
	cfg := Config{HunterID: "protocol-edge", ProcessorAddr: "127.0.0.1:55555", BufferSize: 128,
		CaptureInterfaces: emptyPathCaptureInterfaces(t), Interfaces: []string{"fixture"}, NoFilterPolicy: "allow",
		ForwardMode: "events", EventDeliveryProfile: "memory_only", EventSpoolDir: spoolDir, EventAnalysis: policy}
	var clock atomic.Int64
	if len(elapsed) != 0 {
		require.Len(t, elapsed, len(inputs))
		cfg.LiveObservationNow = func() time.Time { return eventfixture.BaseTime.Add(time.Duration(clock.Load())) }
	}
	h, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	h.ctx, h.cancel = context.WithCancel(t.Context())
	t.Cleanup(h.cancel)
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() {
		h.eventRuntime.Close()
		require.NoError(t, h.eventDispatcher.Close(context.Background()))
		require.NoError(t, h.eventSpool.Close())
	})
	require.NoError(t, h.captureManager.Start(nil))
	t.Cleanup(h.captureManager.Stop)
	consumerDone := make(chan struct{})
	go func() { h.analyzeEvents(); close(consumerDone) }()
	t.Cleanup(func() { h.cancel(); <-consumerDone })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := r.client.StreamEvents(ctx)
	require.NoError(t, err)
	accepted := make(chan struct{})
	releaseSend := make(chan struct{})
	forwarded := make(chan error, 1)
	go func() {
		forwarded <- h.eventForwarder.ServeNegotiated(ctx, stream, cancel, kinds, func() error {
			if err := h.eventForwarder.SetAcceptedKinds(kinds); err != nil {
				return err
			}
			close(accepted)
			select {
			case <-releaseSend:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	t.Cleanup(func() { require.ErrorIs(t, <-forwarded, context.Canceled) })
	select {
	case <-accepted:
	case <-ctx.Done():
		t.Fatal("processor did not accept event ingress")
	}
	buffer := h.captureManager.GetPacketBuffer()
	for index, input := range inputs {
		if len(elapsed) != 0 {
			// The consumer must finish the previous native observation before its
			// source clock can advance to this input's scheduled arrival.
			if index != 0 {
				require.NoError(t, buffer.Drain(ctx))
			}
			clock.Store(int64(elapsed[index]))
		}
		require.True(t, buffer.Send(eventFixtureInActiveCapture(t, h, input)))
	}
	require.NoError(t, buffer.Drain(ctx))
	h.eventRuntime.EOF()
	require.NoError(t, h.eventDispatcher.Flush(ctx))
	require.True(t, h.eventSpool.HasPending(), "event shipment must follow durable producer admission")
	if checkSpool != nil {
		checkSpool(h)
	}
	close(releaseSend)
	require.Eventually(t, func() bool { return !h.eventSpool.HasPending() }, time.Second, time.Millisecond, "the real processor ACK retires the producer's batches")
	require.NoError(t, r.dispatcher.Flush(ctx))
	var delivered []events.Event
	for {
		select {
		case event := <-r.delivered.Events():
			require.True(t, events.HasValidDeliveryIdentity(event.Envelope()))
			require.Equal(t, "protocol-edge", event.Envelope().NodeID)
			delivered = append(delivered, event)
		default:
			return delivered, h.eventForwarder.ProducerSessionID()
		}
	}
}

func pathSSHRecord(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, byte(padding))
	packet = append(packet, payload...)
	return append(packet, make([]byte, padding)...)
}

func protocolSpoolSSHFrames(t *testing.T, at time.Time) []capture.PacketInfo {
	t.Helper()
	payload := make([]byte, 17)
	payload[0] = 20 // SSH_MSG_KEXINIT
	for _, nameList := range []string{"curve25519-sha256,ext-info-c", "ssh-ed25519", "aes128-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-512", "none", "zlib@openssh.com,none", "", ""} {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(nameList)))
		payload = append(payload, nameList...)
	}
	kex := pathSSHRecord(append(payload, 0, 0, 0, 0, 0))
	client := append([]byte("SSH-2.0-path_client\r\n"), kex...)
	server := append([]byte("SSH-2.0-path_server\r\n"), kex...)
	// The separate flow has a valid-looking KEXINIT following NEWKEYS. It
	// cannot yield algorithms or a fingerprint after cleartext parsing stops.
	earlyNewKeys := append([]byte("SSH-2.0-path_upgraded\r\n"), pathSSHRecord([]byte{21})...)
	earlyNewKeys = append(earlyNewKeys, kex...)
	parts := []struct {
		client  bool
		tcp     layers.TCP
		payload []byte
	}{
		{false, layers.TCP{Seq: 9000, Ack: 1001, SYN: true, ACK: true}, nil},
		{false, layers.TCP{Seq: 9001, ACK: true}, server},
		{true, layers.TCP{Seq: 1001, ACK: true}, client[:17]},
		{true, layers.TCP{Seq: 1018, ACK: true}, client[17:]},
		{true, layers.TCP{SrcPort: 40023, Seq: 2000, SYN: true}, nil},
		{true, layers.TCP{SrcPort: 40023, Seq: 2001, ACK: true}, earlyNewKeys},
		{true, layers.TCP{SrcPort: 40024, Seq: 3001, ACK: true}, client},
	}
	inputs := make([]capture.PacketInfo, 0, len(parts))
	for i, part := range parts {
		packet, err := eventfixture.SSHSegment(part.client, part.tcp, part.payload, at.Add(time.Duration(i)*time.Millisecond))
		require.NoError(t, err)
		inputs = append(inputs, packet)
	}
	return inputs
}

func TestSSHSpoolPathPreservesDirectionalRolesAndNegotiatedOmissions(t *testing.T) {
	for _, supportsSSH := range []bool{true, false} {
		name := "current"
		if !supportsSSH {
			name = "without SSH kind"
		}
		t.Run(name, func(t *testing.T) {
			policy := eventconfig.Default()
			policy.Inventory.Enabled = false
			kinds := protoadapter.SupportedKinds(false)
			if !supportsSSH {
				kinds = slices.DeleteFunc(kinds, func(kind eventsv1.EventKind) bool { return kind == eventsv1.EventKind_EVENT_KIND_SSH })
			}
			at := time.Now().UTC()
			inputs := protocolSpoolSSHFrames(t, at)
			dns := dnsNoticeHunterPacket(t)
			dns.Packet.Metadata().Timestamp = at.Add(time.Second)
			inputs = append(inputs, dns)
			receiver := newProtocolSpoolReceiver(t)
			delivered, _ := receiver.observe(t, &policy, t.TempDir(), kinds, inputs, func(h *Hunter) {
				status := h.statsCollector.ToProto(0)
				require.Zero(t, status.PacketsDropped)
				require.Zero(t, status.TransportLosses)
				if supportsSSH {
					require.Zero(t, status.UnsupportedKindLosses)
					return
				}
				coverage := map[uint64]bool{}
				for _, batch := range h.eventSpool.Batches() {
					for _, event := range batch.Events {
						require.Nil(t, event.GetSsh())
					}
					for _, loss := range batch.GetStats().GetLosses() {
						require.Equal(t, eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, loss.Kind)
						require.Equal(t, "protocol-edge", loss.SourceNodeId)
						require.Equal(t, batch.ProducerSessionId, loss.ProducerSessionId)
						for _, interval := range loss.EventSequenceRanges {
							for sequence := interval.First; sequence <= interval.Last; sequence++ {
								require.False(t, coverage[sequence])
								coverage[sequence] = true
							}
						}
					}
				}
				require.Len(t, coverage, 8)
				require.EqualValues(t, len(coverage), status.UnsupportedKindLosses)
			})
			var sshEvents []events.SSHEvent
			var dnsObservations int
			for _, event := range delivered {
				switch event := event.(type) {
				case events.SSHEvent:
					sshEvents = append(sshEvents, event)
				case events.DNSEvent:
					dnsObservations++
				}
			}
			require.Equal(t, 1, dnsObservations)
			if !supportsSSH {
				require.Empty(t, sshEvents)
				return
			}
			require.Len(t, sshEvents, 8)
			completed := map[events.SSHRole]events.SSHEvent{}
			statuses := map[uint16][]events.SSHStatus{}
			for _, event := range sshEvents {
				flow := event.Envelope().Flow
				statuses[flow.SourcePort] = append(statuses[flow.SourcePort], event.Status)
				switch flow.SourcePort {
				case eventfixture.SSHClientPort, eventfixture.SSHServerPort:
					require.Equal(t, events.SSHRoleEvidenceTCPSYNACK, event.RoleEvidence)
					if event.Status == events.SSHStatusComplete {
						completed[event.Role] = event
					}
				case 40023:
					require.Equal(t, events.SSHRoleClient, event.Role)
					if event.Status != events.SSHStatusBanner {
						require.Equal(t, events.SSHStatusPartial, event.Status)
						require.Equal(t, events.SSHReasonNewKeys, event.Reason)
					}
					require.Empty(t, event.HASSH)
					require.Empty(t, event.KEXAlgorithms)
				case 40024:
					require.Equal(t, events.SSHRoleUnknown, event.Role)
					require.Equal(t, events.SSHRoleEvidenceUnknown, event.RoleEvidence)
					require.Empty(t, event.HASSH)
				default:
					t.Fatalf("unexpected SSH source port %d", flow.SourcePort)
				}
			}
			require.Equal(t, map[uint16][]events.SSHStatus{
				eventfixture.SSHClientPort: {events.SSHStatusBanner, events.SSHStatusComplete},
				eventfixture.SSHServerPort: {events.SSHStatusBanner, events.SSHStatusComplete},
				40023:                      {events.SSHStatusBanner, events.SSHStatusPartial},
				40024:                      {events.SSHStatusBanner, events.SSHStatusComplete},
			}, statuses)
			require.Len(t, completed, 2)
			client, server := completed[events.SSHRoleClient], completed[events.SSHRoleServer]
			require.EqualValues(t, eventfixture.SSHClientPort, client.Envelope().Flow.SourcePort)
			require.EqualValues(t, eventfixture.SSHServerPort, server.Envelope().Flow.SourcePort)
			require.Equal(t, client.Envelope().UID, server.Envelope().UID)
			require.Equal(t, "1.0", client.HASSHVersion)
			require.Equal(t, "1.0", server.HASSHVersion)
			require.Equal(t, "cafb69eb1dbb2a4a505b5b25342a4940", client.HASSH)
			require.Equal(t, "bb851e03510687da787151f064db2868", server.HASSH)
		})
	}
}

func TestDNSNoticeSpoolPathPreservesScopedBoundedEvidenceAndGeneration(t *testing.T) {
	t.Run("past hardware clock", func(t *testing.T) { testDNSNoticeSpoolPath(t, eventfixture.BaseTime.Add(-24*time.Hour)) })
	t.Run("future hardware clock", func(t *testing.T) { testDNSNoticeSpoolPath(t, eventfixture.BaseTime.Add(24*time.Hour)) })
}

func testDNSNoticeSpoolPath(t *testing.T, at time.Time) {
	t.Helper()
	policy := dnsNoticeHunterPolicy()
	policy.Inventory.Enabled = false
	policy.DNS.Detector.MaxTrackedSubdomains = 1
	policy.DNS.Detector.MaxSourceIPs = 1
	query := func(iface, source, subdomain string, at time.Time) capture.PacketInfo {
		t.Helper()
		message := &layers.DNS{ID: 42, RD: true, Questions: []layers.DNSQuestion{{Name: []byte(subdomain + ".tunnel.example"), Type: layers.DNSTypeTXT, Class: layers.DNSClassIN}}}
		payload := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(payload, gopacket.SerializeOptions{FixLengths: true}, message))
		packet, err := eventfixture.NetworkDatagram(source, "192.0.2.53", 42000, 53, payload.Bytes(), at)
		require.NoError(t, err)
		packet.Interface = iface
		return packet
	}
	inputs := []capture.PacketInfo{
		query("scope-a", "192.0.2.10", "one", at),
		query("scope-b", "192.0.2.10", "one", at.Add(time.Second)),
		query("scope-a", "192.0.2.11", "two", at.Add(time.Hour)),
		query("scope-a", "192.0.2.11", "three", at.Add(2*time.Second)),
	}
	receiver := newProtocolSpoolReceiver(t)
	kinds := protoadapter.SupportedKinds(false)
	spoolDir := t.TempDir()
	var delivered []events.Event
	var session string
	require.True(t, t.Run("initial policy", func(t *testing.T) {
		delivered, session = receiver.observe(t, policy, spoolDir, kinds, inputs, nil, 0, time.Second, policy.DNS.Debounce-time.Nanosecond, policy.DNS.Debounce)
	}))
	var findings []events.NoticeEvent
	for _, event := range delivered {
		if notice, ok := event.(events.NoticeEvent); ok {
			findings = append(findings, notice)
		}
	}
	require.Len(t, findings, 3)
	for _, notice := range findings {
		require.Equal(t, "protocol-edge", notice.DetectorNodeID)
		require.Equal(t, session, notice.DetectorGeneration)
		require.Equal(t, session, notice.Envelope().ProducerSessionID)
		require.Equal(t, "tunnel.example", notice.DNS.Domain)
		require.EqualValues(t, 1, notice.DNS.UniqueSubdomains)
		require.Len(t, notice.DNS.SourceIPs, 1)
		require.Equal(t, "192.0.2.10", notice.DNS.SourceIPs[0].String())
		require.Len(t, notice.Evidence, 1)
		require.Equal(t, notice.Envelope().UID, notice.Evidence[0].UID)
		require.True(t, notice.Envelope().Timestamp.Equal(notice.Evidence[0].Timestamp))
	}
	first, sibling, later := findings[0], findings[1], findings[2]
	require.True(t, later.Envelope().Timestamp.Equal(inputs[3].Packet.Metadata().Timestamp))
	require.Equal(t, "scope-a", first.Envelope().Provenance.InterfaceName)
	require.Equal(t, "scope-b", sibling.Envelope().Provenance.InterfaceName)
	require.Equal(t, "scope-a", later.Envelope().Provenance.InterfaceName)
	require.EqualValues(t, 1, first.DNS.Queries)
	require.EqualValues(t, 1, sibling.DNS.Queries)
	require.NotEqual(t, first.Envelope().UID, sibling.Envelope().UID)
	require.EqualValues(t, 3, later.DNS.Queries)
	require.True(t, later.DNS.UniqueSubdomainsTruncated)
	require.True(t, later.DNS.SourceIPsTruncated)
	require.True(t, later.EvidenceTruncated)

	// A detector policy change after the processor acknowledges all records
	// starts a new generation when the hunter reopens the same spool.
	t.Run("changed policy", func(t *testing.T) {
		nextPolicy := policy.Clone()
		nextPolicy.DNS.Debounce += time.Second
		restarted, newSession := receiver.observe(t, &nextPolicy, spoolDir, kinds, []capture.PacketInfo{query("scope-a", "192.0.2.10", "one", at)}, nil, 0)
		require.NotEqual(t, session, newSession)
		var fresh []events.NoticeEvent
		for _, event := range restarted {
			if notice, ok := event.(events.NoticeEvent); ok {
				fresh = append(fresh, notice)
			}
		}
		require.Len(t, fresh, 1)
		require.Equal(t, newSession, fresh[0].DetectorGeneration)
		require.Equal(t, newSession, fresh[0].Envelope().ProducerSessionID)
		require.EqualValues(t, 1, fresh[0].DNS.Queries)
		require.False(t, fresh[0].EvidenceTruncated)
		require.NotEqual(t, first.Envelope().EventID, fresh[0].Envelope().EventID)
	})
}
