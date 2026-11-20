//go:build hunter || all

package hunter

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
)

type bindingRTPProcessor struct {
	mu       sync.Mutex
	recorder func(uint64, uint64, uint64)
}

func (p *bindingRTPProcessor) SetRTPAttributionRecorder(recorder func(uint64, uint64, uint64)) {
	p.mu.Lock()
	p.recorder = recorder
	p.mu.Unlock()
}

func (p *bindingRTPProcessor) ProcessPacket(capture.PacketInfo) bool {
	p.mu.Lock()
	record := p.recorder
	p.mu.Unlock()
	if record != nil {
		record(1, 0, 1)
	}
	return false
}

func TestHunterRTPAttributionBindsBeforeDirectProcessingAndPreservesJoinedTail(t *testing.T) {
	c := stats.New()
	h := &Hunter{statsCollector: c}
	epoch := c.ToProto(0).CounterEpoch
	first := &bindingRTPProcessor{}
	h.SetPacketProcessor(first)
	h.packetProcessor.ProcessPacket(capture.PacketInfo{})
	require.EqualValues(t, 1, c.ToProto(0).RtpOwnershipUnresolved)
	first.mu.Lock()
	oldRecord := first.recorder
	first.mu.Unlock()
	release, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); <-release; oldRecord(0, 1, 1) }()
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("joined attribution tail did not finish")
		}
	})
	h.SetPacketProcessor(nil)
	second := &bindingRTPProcessor{}
	h.SetPacketProcessor(second)
	h.packetProcessor.ProcessPacket(capture.PacketInfo{})
	close(release)
	released = true
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("attribution tail did not finish")
	}
	s := c.ToProto(0)
	require.Equal(t, epoch, s.CounterEpoch)
	require.EqualValues(t, 2, s.RtpOwnershipUnresolved)
	require.EqualValues(t, 1, s.RtpOwnershipAmbiguous)
	require.EqualValues(t, 3, s.IdentityInheritanceSuppressed)
	require.Zero(t, s.PacketsDropped)
	require.False(t, s.GetCountersSaturated())
}

func TestHunterRTPAttributionLegacyNilCollectorDoesNotBind(t *testing.T) {
	h := &Hunter{}
	p := &bindingRTPProcessor{}
	h.SetPacketProcessor(p)
	require.Same(t, p, h.packetProcessor)
	require.Nil(t, p.recorder)
	require.NotPanics(t, func() { h.packetProcessor.ProcessPacket(capture.PacketInfo{}) })
}
