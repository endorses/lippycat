package remotecapture

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type workCounterHandler struct {
	types.NoopEventHandler
	got  *management.PacketWorkCounters
	addr string
}

type receiverCounterDelivery struct {
	value *management.RawPacketReceiverCounters
	addr  string
}

type receiverCounterHandler struct {
	types.NoopEventHandler
	deliveries chan receiverCounterDelivery
}

func (h *receiverCounterHandler) OnRawPacketReceiverCounters(value *management.RawPacketReceiverCounters, addr string) {
	h.deliveries <- receiverCounterDelivery{value: value, addr: addr}
}

type receiverCounterStatusClient struct {
	management.ManagementServiceClient
	snapshots chan *management.StatusResponse
}

func (c receiverCounterStatusClient) GetHunterStatus(ctx context.Context, _ *management.StatusRequest, _ ...grpc.CallOption) (*management.StatusResponse, error) {
	select {
	case value := <-c.snapshots:
		return value, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestRemoteTerminalReceiverStatusUsesProcessorSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		handler := &receiverCounterHandler{deliveries: make(chan receiverCounterDelivery)}
		snapshots := make(chan *management.StatusResponse, 2)
		c := &Client{addr: "terminal", handler: handler, mgmtClient: receiverCounterStatusClient{snapshots: snapshots}, ctx: ctx}
		report := &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "store", CommittedPacketProducts: proto.Uint64(0), CommittedSaturated: proto.Bool(false)}
		foreign := &management.ConnectedHunter{Stats: &management.HunterStats{RawPackets: &management.RawPacketStatus{
			Receiver: &management.RawPacketReceiverCounters{Version: 1, CounterEpoch: "foreign"},
		}}}
		snapshots <- &management.StatusResponse{
			Hunters:        []*management.ConnectedHunter{foreign},
			ProcessorStats: &management.ProcessorStats{RawPackets: &management.RawPacketStatus{Receiver: report}},
		}
		snapshots <- &management.StatusResponse{Hunters: []*management.ConnectedHunter{foreign}}
		require.NoError(t, c.SubscribeHunterStatus())
		got := <-handler.deliveries
		require.Equal(t, "terminal", got.addr)
		require.True(t, proto.Equal(report, got.value))
		*got.value.CommittedPacketProducts = 9
		require.Zero(t, *report.CommittedPacketProducts)
		require.Nil(t, (<-handler.deliveries).value)
	})
}

func (h *workCounterHandler) OnPacketWorkCounters(value *management.PacketWorkCounters, addr string) {
	h.got = value
	h.addr = addr
}
func TestRemoteProcessorCountersOwnSnapshotsAndClearOlderSource(t *testing.T) {
	h := &workCounterHandler{}
	c := &Client{addr: "receiver", handler: h}
	work := &management.PacketWorkCounters{Version: 1, CounterEpoch: "processor", ProcessedPacketProducts: 7}
	c.deliverPacketWorkCounters(work)
	work.ProcessedPacketProducts = 99
	require.EqualValues(t, 7, h.got.ProcessedPacketProducts)
	require.Equal(t, "receiver", h.addr)
	c.deliverPacketWorkCounters(nil)
	require.Nil(t, h.got)
	for _, state := range []string{"absent", "zero", "value", "future"} {
		report := &management.ConnectedHunter{HunterId: "edge"} // No source stats required for registration receipts.
		if state != "absent" {
			report.PacketReceiptCounters = &management.PacketReceiptCounters{Version: 1, CounterEpoch: "registration"}
		}
		if state == "value" {
			report.PacketReceiptCounters.AcceptedPacketProducts = 7
		}
		if state == "future" {
			report.PacketReceiptCounters.Version = 99
		}
		raw, err := proto.Marshal(report)
		require.NoError(t, err)
		decoded := &management.ConnectedHunter{}
		require.NoError(t, proto.Unmarshal(raw, decoded))
		got := c.convertToHunterInfo(decoded)
		require.True(t, got.StatsUnavailable)
		require.True(t, proto.Equal(report.PacketReceiptCounters, got.PacketReceiptCounters))
		if decoded.PacketReceiptCounters != nil {
			decoded.PacketReceiptCounters.CounterEpoch = "changed"
			require.Equal(t, "registration", got.PacketReceiptCounters.CounterEpoch)
		}
	}
}
