//go:build hunter || all

package voip

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterSMSPrivateClockBindingSurvivesConfigAndCrossTransportDrain(t *testing.T) {
	forwarder := &recordingHunterForwarder{}
	buffers := NewBufferManager(time.Minute, 20)
	t.Cleanup(buffers.Close)
	tracker := TestCallTracker(t)
	p := NewVoIPPacketProcessor(tracker, forwarder, buffers)
	tcp := NewHunterForwardHandler(tracker, forwarder, buffers)
	p.SetTCPHandler(tcp)
	t.Cleanup(p.Close)
	p.SetApplicationFilter(&mutablePayloadFilter{needle: "alice"})
	p.SetSMSObservationDomain(7)
	clock := observationclock.NewReplay()
	require.Error(t, p.SetSMSObservationClock(nil))
	require.NoError(t, p.SetSMSObservationClock(clock))
	require.Error(t, p.SetSMSObservationClock(observationclock.NewReplay()))
	// Replacing the unused default SMS configuration preserves the same binding
	// and one controller across UDP and TCP.
	require.NoError(t, p.SetSMSConfig(smsflow.Config{Keywords: []string{"secret"}}))
	require.Same(t, p.udpHandler.capturePolicy.sms, p.tcpHandler.capturePolicy.sms)
	require.Same(t, clock, p.udpHandler.capturePolicy.smsClock)
	require.Same(t, clock, p.tcpHandler.capturePolicy.smsClock)
	clock.Advance(time.Time{})
	fixture := &udpSelectionHarness{t: t, ip: "192.0.2.1", peer: "198.51.100.2", family: "ipv4"}
	packet := fixture.packet(5060, 5060, hunterSMS(t, "udp-part", "sec", 1, 1))
	packet.Metadata().Timestamp = time.Unix(100, 0)
	p.udpHandler.HandleUDPPacket(capture.PacketInfo{Packet: packet, Interface: "test0", LinkType: layers.LinkTypeEthernet}, packet.TransportLayer().(*layers.UDP))
	require.NoError(t, p.DrainSIP(context.Background()))
	require.Equal(t, 1, p.udpHandler.capturePolicy.sms.Stats().PendingMessages)
	// Advancing an unrelated/raw reader cannot change this protocol-owned clock.
	rawClock := observationclock.NewReplay()
	rawClock.Advance(time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC))
	p.udpHandler.capturePolicy.sms.ExpireCurrent()
	require.Equal(t, 1, p.udpHandler.capturePolicy.sms.Stats().PendingMessages)
	nf, tf := hunterFlow(t)
	require.True(t, tcp.HandleSIPMessageAt(hunterSMS(t, "tcp-part", "ret", 2, 2), "tcp-part", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Unix(101, 0)))
	require.NoError(t, p.DrainSIP(context.Background()))
	require.Equal(t, 2, forwarder.count())
	require.Zero(t, p.udpHandler.capturePolicy.sms.Stats().PendingMessages)
	require.True(t, clock.Now().IsZero())
}
