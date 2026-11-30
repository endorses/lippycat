package remotecapture

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type offlineMonitorHandler struct {
	types.NoopEventHandler
	packets      chan []types.PacketDisplay
	disconnected chan error
	events       chan types.EventBatch
}

func (h *offlineMonitorHandler) OnPacketBatch(packets []types.PacketDisplay) { h.packets <- packets }
func (h *offlineMonitorHandler) OnDisconnect(_ string, err error)            { h.disconnected <- err }
func (h *offlineMonitorHandler) OnEventBatch(batch types.EventBatch)         { h.events <- batch }

type offlineMonitorServer struct {
	data.UnimplementedDataServiceServer
	requests chan *data.SubscribeRequest
	messages chan *data.PacketBatch
	done     chan struct{}
}

func (s *offlineMonitorServer) SubscribePackets(request *data.SubscribeRequest, stream data.DataService_SubscribePacketsServer) error {
	defer close(s.done)
	s.requests <- proto.Clone(request).(*data.SubscribeRequest)
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case batch := <-s.messages:
			if err := stream.Send(batch); err != nil {
				return err
			}
		}
	}
}

func offlineMonitoringSubscription(t *testing.T) (*Client, *offlineMonitorServer, *offlineMonitorHandler) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	service := &offlineMonitorServer{requests: make(chan *data.SubscribeRequest, 1), messages: make(chan *data.PacketBatch, 1), done: make(chan struct{})}
	data.RegisterDataServiceServer(server, service)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	connection, err := grpc.NewClient("passthrough:///offline-monitor", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	handler := &offlineMonitorHandler{packets: make(chan []types.PacketDisplay, 8), disconnected: make(chan error, 2), events: make(chan types.EventBatch, 64)}
	client := &Client{ctx: ctx, cancel: cancel, conn: connection, dataClient: data.NewDataServiceClient(connection), eventClient: eventsv1.NewEventServiceClient(connection), handler: handler, nodeID: "processor", calls: make(map[string]*types.CallInfo), rtpStats: make(map[string]*rtpQualityStats)}
	t.Cleanup(func() {
		cancel()
		require.NoError(t, connection.Close())
		server.Stop()
		require.NoError(t, listener.Close())
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("monitor server did not join")
		}
	})
	return client, service, handler
}
func receiveOfflineDisplay(t *testing.T, handler *offlineMonitorHandler) []types.PacketDisplay {
	t.Helper()
	select {
	case packets := <-handler.packets:
		return packets
	case err := <-handler.disconnected:
		t.Fatalf("monitor disconnected: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("monitor packet delivery did not complete")
	}
	return nil
}

func TestRemotePacketSubscriptionNegotiatesExactOfflineFactsWithoutLiveExpiry(t *testing.T) {
	client, server, handler := offlineMonitoringSubscription(t)
	_, err := client.updateCallStateE(remoteSMSPacket(1, "live-call", "pending"), "live-hunter")
	require.NoError(t, err)
	expectedSMS := types.CloneSMSRecords(client.calls["live-call"].SMS)
	require.NoError(t, client.StreamPacketsWithFilter([]string{"file-hunter"}))
	select {
	case request := <-server.requests:
		require.EqualValues(t, 1, request.OfflineProvenanceVersion)
		require.EqualValues(t, 1, request.PacketViewProfile)
		require.EqualValues(t, 32, request.RawLinkTypeBits)
	case <-time.After(5 * time.Second):
		t.Fatal("monitor subscription did not reach server")
	}
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	packet := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at, false)
	packet.Metadata = proto.Clone(remoteSMSPacket(1, "live-call", "unrelated").Metadata).(*data.PacketMetadata)
	original := proto.Clone(packet)
	server.messages <- &data.PacketBatch{HunterId: "file-hunter", ProducerSessionId: "session", CaptureEpoch: "transport", Packets: []*data.CapturedPacket{packet}}
	displays := receiveOfflineDisplay(t, handler)
	require.Len(t, displays, 1)
	require.True(t, displays[0].Timestamp.Equal(at))
	require.Equal(t, packet.Data, displays[0].RawData)
	require.Empty(t, displays[0].CaptureCallKey)
	client.callsMu.RLock()
	require.Equal(t, expectedSMS, client.calls["live-call"].SMS, "file progress cannot expire or replace live SMS/call retention")
	require.Len(t, client.calls, 1)
	client.callsMu.RUnlock()
	require.True(t, proto.Equal(original, packet), "monitor transport/conversion never strips or rewrites physical facts")
	// A legacy server may send no sidecars after the additive capability offer.
	legacy := monitoringDNSPacket(t)
	server.messages <- &data.PacketBatch{HunterId: "legacy", Packets: []*data.CapturedPacket{legacy}}
	require.Len(t, receiveOfflineDisplay(t, handler), 1)
	// A malformed sidecar disconnects before display or live state mutation.
	malformed := proto.Clone(packet).(*data.CapturedPacket)
	malformed.OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1_000_000_000
	server.messages <- &data.PacketBatch{HunterId: "file-hunter", ProducerSessionId: "session", Packets: []*data.CapturedPacket{malformed}}
	select {
	case err := <-handler.disconnected:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("malformed offline sidecar was not refused")
	}
	select {
	case <-handler.packets:
		t.Fatal("malformed packet reached display")
	default:
	}
}

func TestRemotePacketAnalysisRejectsOfflineProfilesBeforeState(t *testing.T) {
	for name, change := range map[string]func(*data.CapturedPacket){
		"future":  func(p *data.CapturedPacket) { p.OfflineProvenance.Version++ },
		"unknown": func(p *data.CapturedPacket) { p.OfflineProvenance.ProtoReflect().SetUnknown([]byte{0xa0, 0x06, 1}) },
		"timestamp": func(p *data.CapturedPacket) {
			p.OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1_000_000_000
		},
		"recipe": func(p *data.CapturedPacket) { p.PacketViewRecipe = &data.PacketViewRecipe{Version: 2} },
	} {
		t.Run(name, func(t *testing.T) {
			analysis, _ := newMonitoringAnalysis(t)
			packet := remoteOfflinePacket(t, monitoringDNSPacket(t), time.Unix(100, 0), time.Unix(100, 0), false)
			change(packet)
			require.Error(t, analysis.observe(&data.PacketBatch{HunterId: "file", ProducerSessionId: "session", Packets: []*data.CapturedPacket{packet}, MonitorEventAnalysis: data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED}))
			require.Nil(t, analysis.runtime, "closed profile refusal precedes analysis owner allocation")
			require.Nil(t, analysis.dispatcher)
		})
	}
	// Capability is additive; sidecar-free packets stay admitted by the same validator.
	require.NoError(t, packetwire.ValidateBatchRepresentations(&data.PacketBatch{Packets: []*data.CapturedPacket{monitoringDNSPacket(t)}}, 1, 1))
}
