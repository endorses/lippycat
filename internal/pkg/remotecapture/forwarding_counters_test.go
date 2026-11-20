package remotecapture

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"testing"
)

type forwardingCounterHandler struct {
	types.NoopEventHandler
	got  *management.ForwardingCounters
	addr string
}

func (h *forwardingCounterHandler) OnForwardingCounters(value *management.ForwardingCounters, addr string) {
	h.got = value
	h.addr = addr
}
func TestRemoteForwardingCounterCallbackOwnsFutureAndClearsNil(t *testing.T) {
	h := &forwardingCounterHandler{}
	c := &Client{addr: "receiver", handler: h}
	value := &management.ForwardingCounters{Version: 99, CounterEpoch: "forwarding", DroppedBatchAttempts: 7}
	c.deliverForwardingCounters(value)
	value.CounterEpoch = "changed"
	value.DroppedBatchAttempts = 99
	require.Equal(t, "forwarding", h.got.CounterEpoch)
	require.EqualValues(t, 7, h.got.DroppedBatchAttempts)
	require.EqualValues(t, 99, h.got.Version)
	require.Equal(t, "receiver", h.addr)
	c.deliverForwardingCounters(nil)
	require.Nil(t, h.got)
	c.handler = &types.NoopEventHandler{}
	c.deliverForwardingCounters(value)
}
