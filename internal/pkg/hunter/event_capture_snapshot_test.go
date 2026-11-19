//go:build hunter || all

package hunter

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type eventCaptureSnapshotPeer struct {
	management.UnimplementedFilterPolicyServiceServer
	initial    *management.SignedPolicySnapshot
	updates    chan *management.SignedPolicySnapshot
	subscribed chan struct{}
	once       sync.Once
}

func (p *eventCaptureSnapshotPeer) GetSnapshot(context.Context, *management.PolicySnapshotRequest) (*management.SignedPolicySnapshot, error) {
	return p.initial, nil
}
func (p *eventCaptureSnapshotPeer) SubscribeSnapshots(_ *management.PolicySnapshotRequest, stream grpc.ServerStreamingServer[management.SignedPolicySnapshot]) error {
	p.once.Do(func() { close(p.subscribed) })
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case snapshot := <-p.updates:
			if err := stream.Send(snapshot); err != nil {
				return err
			}
		}
	}
}

func TestSubscribedSignedCaptureSnapshotDrainsEventCustodyBeforePublication(t *testing.T) {
	cfg, key := policyfixture.Config(t)
	verifier, err := filterpolicy.NewVerifier(cfg)
	require.NoError(t, err)
	now := time.Now()
	sign := func(revision uint64, pattern string) *management.SignedPolicySnapshot {
		signed, err := verifier.SignSnapshot(key, &management.PolicySnapshot{ProtocolVersion: 2, OwnerKind: "shared", Domain: cfg.Domain, AuthorityId: cfg.AuthorityID, Revision: revision,
			Filters:     []*management.Filter{{Id: "shared/capture/ip", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: pattern}},
			ValidFromNs: now.Add(-time.Minute).UnixNano(), ValidUntilNs: now.Add(time.Minute).UnixNano(), SourceIds: []string{"event-capture-edge"}, AllowOfflineCapture: true,
			SelectionGrants: []*management.CaptureSelectionGrant{{Id: "opaque", Revision: revision, ProcessorId: "processor", Scopes: []*management.CaptureSelectionScope{{HunterId: "event-capture-edge"}}, NotBeforeNs: now.Add(-time.Minute).UnixNano(), ExpiresAtNs: now.Add(time.Minute).UnixNano(), Purpose: management.CaptureSelectionPurpose_CAPTURE_SELECTION_PURPOSE_MEDIA}},
		})
		require.NoError(t, err)
		return signed
	}
	peer := &eventCaptureSnapshotPeer{initial: sign(1, "10.0.0.1"), updates: make(chan *management.SignedPolicySnapshot, 1), subscribed: make(chan struct{})}
	replacement := sign(2, "192.0.2.1")
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	management.RegisterFilterPolicyServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		if serveErr := <-served; serveErr != nil {
			require.ErrorIs(t, serveErr, grpc.ErrServerStopped)
		}
	})
	conn, err := grpc.NewClient("passthrough:///capture-policy", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	cfg.SigningKeyFile = ""
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	h, err := New(eventFixtureConfig(t, Config{EventAnalysis: &policy, HunterID: "event-capture-edge", ProcessorAddr: "processor:55555", ForwardMode: "events", EventDeliveryProfile: "reliable", EventSpoolDir: t.TempDir(), FilterPolicy: cfg, SupportedFilterTypes: []string{"ip_address"}}))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	h.ctx, h.cancel = ctx, cancel
	subscribedDone := make(chan struct{})
	subscribeStarted := false
	t.Cleanup(func() {
		cancel()
		require.NoError(t, conn.Close())
		if subscribeStarted {
			select {
			case <-subscribedDone:
			case <-time.After(time.Second):
				t.Error("shared policy subscription did not stop")
			}
		}
		h.eventMu.Lock()
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		var dispatcherErr, spoolErr error
		if h.eventDispatcher != nil {
			dispatcherErr = h.eventDispatcher.Close(context.Background())
		}
		if h.eventSpool != nil {
			spoolErr = h.eventSpool.Close()
		}
		h.eventMu.Unlock()
		require.NoError(t, dispatcherErr)
		require.NoError(t, spoolErr)
		if h.applicationFilter != nil {
			h.applicationFilter.Close()
		}
		require.NoError(t, h.Close())
	})
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.SetSourceID(h.config.HunterID))
	h.applicationFilter = af
	h.filterManager.SetApplicationFilterUpdater(af)
	require.NoError(t, h.filterManager.InitializePolicy(ctx, conn))
	require.NoError(t, h.initializeEventForwarding())
	oldRuntime, oldDispatcher := h.eventRuntime, h.eventDispatcher
	oldSession := h.eventForwarder.ProducerSessionID()
	// A real runtime observation has no completed connection event until Close.
	// Its EOF-generated event must acquire durable old-session custody first.
	info := mailForwardingPacket(t)
	// Remove SMTP payload so Observe itself emits no application event. Only
	// closing this pending SYN connection can generate the first retained batch.
	raw := gopacket.NewSerializeBuffer()
	require.NoError(t, info.Packet.TransportLayer().(*layers.TCP).SetNetworkLayerForChecksum(info.Packet.NetworkLayer().(*layers.IPv4)))
	require.NoError(t, gopacket.SerializeLayers(raw, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, info.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet), info.Packet.NetworkLayer().(*layers.IPv4), info.Packet.TransportLayer().(*layers.TCP)))
	packet := gopacket.NewPacket(raw.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	*packet.Metadata() = *info.Packet.Metadata()
	packet.Metadata().CaptureLength = len(raw.Bytes())
	packet.Metadata().Length = len(raw.Bytes())
	info.Packet = packet
	require.NoError(t, oldRuntime.ObservePacket(eventanalysis.Source{NodeID: h.config.HunterID}, info))
	// Direct runtime admission models an already observed event session, beyond
	// the startup handoff normally performed by Start's analyzeEvents consumer.
	h.eventAnalysisStarted.Store(true)
	require.False(t, h.eventSpool.HasPending())
	selected, _, oldProof := af.MatchPacketWithSelectionProof(info.Packet)
	require.True(t, selected)
	subscribeStarted = true
	go func() { defer close(subscribedDone); h.filterManager.Subscribe(ctx, ctx, nil) }()
	select {
	case <-peer.subscribed:
	case <-time.After(time.Second):
		t.Fatal("shared policy subscription did not start")
	}
	peer.updates <- replacement
	require.Eventually(t, func() bool {
		filters := h.filterManager.GetFilters()
		return h.eventSpool.HasPending() || len(filters) == 1 && filters[0].Pattern == "192.0.2.1"
	}, 2*time.Second, time.Millisecond)
	require.True(t, h.eventSpool.HasPending(), "subscribed signed update must flush old runtime before publishing new matchers")
	require.Equal(t, "10.0.0.1", h.filterManager.GetFilters()[0].Pattern)
	current, _ := af.CurrentSelection(oldProof)
	require.True(t, current, "previous matcher lifetime stays installed while old custody awaits ACK")
	require.ErrorContains(t, oldRuntime.ObservePacket(eventanalysis.Source{NodeID: h.config.HunterID}, info), "closed")
	if h.eventMu.TryRLock() {
		h.eventMu.RUnlock()
		t.Fatal("event observation boundary opened before historical custody ACK")
	}
	batches := h.eventSpool.Batches()
	require.NotEmpty(t, batches)
	var last uint64
	connectionFlushed := false
	for _, batch := range batches {
		require.Equal(t, oldSession, batch.ProducerSessionId)
		last = max(last, batch.BatchSequence)
		for _, event := range batch.Events {
			connectionFlushed = connectionFlushed || event.GetConn() != nil
		}
	}
	require.True(t, connectionFlushed, "old runtime Close must flush its actual connection event")
	require.NoError(t, h.eventSpool.Ack(h.config.HunterID, oldSession, last))
	require.Eventually(t, func() bool {
		filters := h.filterManager.GetFilters()
		return len(filters) == 1 && filters[0].Pattern == "192.0.2.1"
	}, 2*time.Second, time.Millisecond)
	h.eventMu.RLock()
	newSession := h.eventForwarder.ProducerSessionID()
	newRuntime := h.eventRuntime
	h.eventMu.RUnlock()
	require.NotEqual(t, oldSession, newSession)
	require.NotSame(t, oldRuntime, newRuntime)
	// Publishing the successor follows dispatcher.Close. Pending custody and
	// runtime closure alone can be observed before dispatcher shutdown begins.
	require.False(t, oldDispatcher.Enqueue(events.NewDNSEvent(events.Envelope{})), "closed old dispatcher cannot admit new observations")
	current, _ = af.CurrentSelection(oldProof)
	require.False(t, current)
	require.False(t, h.eventSpool.HasPending())
	require.True(t, proto.Equal(replacement.Snapshot.Filters[0], h.filterManager.GetFilters()[0]))
}
