//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

type pendingVoIPEventSink struct {
	packet   capture.PacketInfo
	drainTCP func(capture.PacketInfo) error
	publish  func(context.Context, capture.PacketInfo) error
}

func (s *pendingVoIPEventSink) ProcessPacket(info capture.PacketInfo) bool {
	s.packet = info
	return false // Native selection publishes through its sink.
}

func (s *pendingVoIPEventSink) DrainSIP(ctx context.Context) error {
	return s.publish(ctx, s.packet)
}

func (s *pendingVoIPEventSink) DrainTCP(context.Context) error {
	return s.drainTCP(s.packet)
}

func TestLiveVoIPEventPolicyDrainsSelectedOriginalBeforeProducerRotation(t *testing.T) {
	t.Run("UDP only", func(t *testing.T) { testLiveVoIPEventPolicyDrain(t, true) })
	t.Run("TCP parser before SIP sink", func(t *testing.T) { testLiveVoIPEventPolicyDrain(t, false) })
}

func testLiveVoIPEventPolicyDrain(t *testing.T, udpOnly bool) {
	t.Helper()
	h, err := New(Config{HunterID: "edge", ProcessorAddr: "processor:55555", VoIPMode: true, VoIPEventUDPOnly: udpOnly,
		ForwardMode: "events", EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	h.ctx, h.cancel = context.WithCancel(t.Context())
	defer h.cancel()
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() { closeDNSEventPipeline(t, h) })
	require.NoError(t, h.captureManager.PrepareBuffer())
	t.Cleanup(h.captureManager.Stop)

	previous := h.eventForwarder.ProducerSessionID()
	parserJoined := false
	sink := &pendingVoIPEventSink{publish: func(ctx context.Context, packet capture.PacketInfo) error {
		if parserJoined == udpOnly {
			return errors.New("unexpected parser drain state before joining the SIP sink")
		}
		if !h.eventMu.TryRLock() {
			return errors.New("event writer excludes the pending native callback")
		}
		defer h.eventMu.RUnlock()
		if packet.Packet == nil {
			return errors.New("native publication joined before capture reader")
		}
		return h.eventRuntime.ObservePacket(eventanalysis.Source{NodeID: h.config.HunterID}, packet)
	}}
	sink.drainTCP = func(packet capture.PacketInfo) error {
		if packet.Packet == nil || !h.eventMu.TryRLock() {
			return errors.New("TCP parser joined outside the capture-to-publication boundary")
		}
		defer h.eventMu.RUnlock()
		parserJoined = true
		return nil
	}
	h.SetPacketProcessor(sink)
	info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, []byte("selected"), eventfixture.BaseTime)
	require.NoError(t, err)
	buffer := h.captureManager.GetPacketBuffer()
	require.NoError(t, buffer.SendBlockingContext(h.ctx, info))
	go func() {
		for packet := range buffer.Receive() {
			if packet.RunDrainBarrier() {
				return
			}
			sink.ProcessPacket(packet)
		}
	}()
	var historical []string
	err = h.ApplyPolicyChangeWithHistoricalReplay(func() error {
		if len(historical) != 1 || historical[0] != previous {
			return errors.New("selected connection did not settle under its original producer")
		}
		return nil
	}, func() error {
		for _, batch := range h.eventSpool.Batches() {
			for _, event := range batch.GetEvents() {
				if event.GetConn() != nil {
					historical = append(historical, batch.GetProducerSessionId())
				}
			}
			if err := h.eventSpool.Ack(batch.GetSourceNodeId(), batch.GetProducerSessionId(), batch.GetBatchSequence()); err != nil {
				return err
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.NotEqual(t, previous, h.eventForwarder.ProducerSessionID())
	require.Zero(t, h.eventRuntime.Stats().Observed)
}
