//go:build hunter || all

package voip

import (
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterSMSRetentionBindingOrdersAndMultipart(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		for _, ownerFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/owner-first=%t", transport, ownerFirst), func(t *testing.T) {
				owner := sipretention.New(8<<20, 8<<20)
				tracker := TestCallTracker(t)
				buffers := NewBufferManager(time.Minute, 20)
				forwarder := &recordingHunterForwarder{}
				p := NewVoIPPacketProcessor(tracker, forwarder, buffers)
				h := NewHunterForwardHandler(tracker, forwarder, buffers)
				p.SetTCPHandler(h)
				t.Cleanup(func() { p.Close(); h.Close(); buffers.Close() })
				bind := func() { require.NoError(t, p.SetSIPRetention(owner)) }
				if ownerFirst {
					bind()
				}
				require.NoError(t, p.SetSMSConfig(smsflow.Config{Keywords: []string{"secret"}}))
				if !ownerFirst {
					bind()
				}
				p.SetApplicationFilter(&mutablePayloadFilter{needle: "alice"})
				nf, tf := hunterFlow(t)
				for part, text := range []string{"sec", "ret"} {
					id := fmt.Sprintf("retained-%d", part)
					raw := hunterSMS(t, id, text, part+1, byte(part+1))
					if transport == "tcp" {
						h.HandleSIPMessageAt(raw, id, "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now())
					} else {
						fixture := &udpSelectionHarness{t: t, ip: "192.0.2.1", peer: "198.51.100.2", family: "ipv4"}
						packet := fixture.packet(5060, 5060, raw)
						p.udpHandler.HandleUDPPacket(capture.PacketInfo{Packet: packet, Interface: "test0", LinkType: layers.LinkTypeEthernet}, packet.TransportLayer().(*layers.UDP))
					}
					if part == 0 {
						require.Eventually(t, func() bool { return p.udpHandler.capturePolicy.sms.Stats().PendingMessages == 1 }, time.Second, time.Millisecond)
						require.Zero(t, forwarder.count())
						require.Positive(t, owner.Snapshot().PayloadBytes)
						require.Positive(t, owner.Snapshot().MetadataBytes)
					}
				}
				require.Eventually(t, func() bool { return forwarder.count() == 2 }, time.Second, time.Millisecond)
				p.Close()
				h.Close()
				buffers.Close()
				tracker.Shutdown()
				for _, record := range forwarder.records {
					require.Equal(t, "secret", record.meta.Sip.Sms.Assembly.Text)
				}
				require.Zero(t, owner.Snapshot().PayloadBytes)
				require.Zero(t, owner.Snapshot().MetadataBytes)
			})
		}
	}
}

func TestHunterSMSRetentionRefusalReportsExactAxis(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		for _, payload := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/payload=%t", transport, payload), func(t *testing.T) {
				want := sipretention.ErrMetadataFull
				if payload {
					want = sipretention.ErrPayloadFull
				}
				owner := sipretention.New(8<<20, 8<<20)
				tracker := TestCallTracker(t)
				buffers := NewBufferManager(time.Minute, 20)
				forwarder := &recordingHunterForwarder{}
				p := NewVoIPPacketProcessor(tracker, forwarder, buffers)
				h := NewHunterForwardHandler(tracker, forwarder, buffers)
				p.SetTCPHandler(h)
				t.Cleanup(func() { p.Close(); h.Close(); buffers.Close() })
				require.NoError(t, p.SetSIPRetention(owner))
				require.NoError(t, p.SetSMSConfig(smsflow.Config{Keywords: []string{"secret"}}))
				failures := make(chan error, 16)
				require.NoError(t, p.SetSIPRetentionErrorHandler(func(err error) { failures <- err }))
				p.SetApplicationFilter(&mutablePayloadFilter{needle: "alice"})
				// An independently retained sibling fills only the selected axis after
				// controller startup, so refusal belongs to processing rather than binding.
				snapshot := owner.Snapshot()
				var heldPayload, heldMetadata uint64
				if payload {
					heldPayload = snapshot.PayloadLimit - snapshot.PayloadBytes
				} else {
					heldMetadata = snapshot.MetadataLimit - snapshot.MetadataBytes
				}
				require.NoError(t, owner.Reserve(heldPayload, heldMetadata))
				held := true
				t.Cleanup(func() {
					if held {
						owner.Release(heldPayload, heldMetadata)
					}
				})
				raw := hunterSMS(t, "refused", "sec", 1, 1)
				if transport == "tcp" {
					nf, tf := hunterFlow(t)
					h.HandleSIPMessageAt(raw, "refused", "192.0.2.1:5060", "198.51.100.2:5060", nf, tf, time.Now())
				} else {
					fixture := &udpSelectionHarness{t: t, ip: "192.0.2.1", peer: "198.51.100.2", family: "ipv4"}
					packet := fixture.packet(5060, 5060, raw)
					p.udpHandler.HandleUDPPacket(capture.PacketInfo{Packet: packet, Interface: "test0", LinkType: layers.LinkTypeEthernet}, packet.TransportLayer().(*layers.UDP))
				}
				select {
				case err := <-failures:
					require.ErrorIs(t, err, want)
				case <-time.After(time.Second):
					t.Fatal("retention refusal was not reported")
				}
				p.Close()
				h.Close()
				buffers.Close()
				tracker.Shutdown()
				owner.Release(heldPayload, heldMetadata)
				held = false
				require.Zero(t, forwarder.count())
				require.Zero(t, owner.Snapshot().PayloadBytes)
				require.Zero(t, owner.Snapshot().MetadataBytes)
			})
		}
	}
}
