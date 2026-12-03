//go:build all

package hunter

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHunterMultipartSMSRequiresBothOriginalRulesThroughSend(t *testing.T) {
	for _, tc := range []struct {
		name                                                                                        string
		disk, withdrawBeforeSeal, withdrawBeforeSend, expireBeforeSend, finish, abort, lateResponse bool
	}{
		{name: "current in memory"},
		{name: "late responses after original handoff", lateResponse: true},
		{name: "clean EOF before seal", finish: true},
		{name: "abort before seal", abort: true},
		{name: "withdraw before seal", withdrawBeforeSeal: true},
		{name: "withdraw after seal in memory", withdrawBeforeSend: true},
		{name: "current after disk overflow", disk: true},
		{name: "expiry after disk overflow", disk: true, expireBeforeSend: true},
		{name: "withdraw after disk overflow", disk: true, withdrawBeforeSend: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			retention := sipretention.New(0, 0)
			t.Cleanup(func() {
				require.Zero(t, retention.Snapshot().PayloadBytes)
				require.Zero(t, retention.Snapshot().MetadataBytes)
			})
			collector := stats.New()
			config := forwarding.Config{BatchSize: 8, BatchTimeout: time.Hour, DeferAdmission: true, SendTimeout: time.Second}
			queue := make(chan *pipeline.PacketBatch, 2)
			if tc.disk {
				queue = make(chan *pipeline.PacketBatch)
				config.DiskBufferEnabled = true
				config.DiskBufferDir = t.TempDir()
				config.DiskBufferMaxSize = 1 << 20
			}
			manager := forwarding.New(config, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
			filter, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(filter.Close)
			first := &management.Filter{Id: "first", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "first-sms"}
			second := &management.Filter{Id: "second", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "second-sms"}
			require.NoError(t, filter.UpdateFiltersChecked([]*management.Filter{first, second}))
			manager.SetApplicationFilter(filter)
			owner := &Hunter{ctx: ctx, config: Config{VoIPMode: true}, packetProducer: manager, applicationFilter: filter, statsCollector: collector}
			buffers := voip.NewBufferManager(time.Minute, 10)
			t.Cleanup(buffers.Close)
			tracker := voip.NewCallTracker()
			t.Cleanup(tracker.Shutdown)
			processor := voip.NewVoIPPacketProcessor(tracker, owner, buffers)
			t.Cleanup(processor.Close)
			tcp := voip.NewHunterForwardHandler(tracker, owner, buffers)
			processor.SetTCPHandler(tcp)
			require.NoError(t, processor.SetSIPRetention(retention))
			processor.SetApplicationFilter(filter)
			require.NoError(t, processor.SetCapturePolicies(voip.CapturePolicies{Signalling: voip.SignallingMatched, Media: voip.MediaLocal}, nil))
			at := time.Unix(1000, 0)
			clock := observationclock.NewReplay()
			clock.Advance(at)
			require.NoError(t, processor.SetSMSObservationClock(clock))
			require.NoError(t, processor.SetSMSConfig(smsflow.Config{Keywords: []string{"secret"}, Assembly: sms.Config{Lifetime: time.Minute}}))
			network := gopacket.NewFlow(layers.EndpointIPv4, []byte{192, 0, 2, 1}, []byte{198, 51, 100, 2})
			transport := gopacket.NewFlow(layers.EndpointTCPPort, []byte{0x13, 0xc4}, []byte{0x13, 0xc4})
			for i, part := range []struct{ id, text string }{{"first-sms", "sec"}, {"second-sms", "ret"}} {
				payload := eventfixture.MultipartSMSMessage(part.id, part.text, 0x42, byte(i+1))
				payload = bytes.Replace(payload, []byte("Via:"), []byte("P-Asserted-Identity: <sip:"+part.id+"@example.test>\r\nVia:"), 1)
				require.True(t, tcp.HandleSIPMessageAt(payload, part.id, "192.0.2.1:5060", "198.51.100.2:5060", network, transport, at.Add(time.Duration(i)*time.Millisecond)))
				require.NoError(t, processor.DrainSIP(ctx))
			}
			var staged uint64
			holdings, _ := collector.HoldingRegistry().Snapshot()
			for _, holding := range holdings {
				if holding.Kind == data.PacketHoldingKind_PACKET_HOLDING_KIND_STAGING {
					staged += holding.PacketProducts
				}
			}
			require.EqualValues(t, 2, staged, "both keyword-selected parts must be pending before producer seal")
			withdraw := func() error { return filter.UpdateFiltersChecked([]*management.Filter{second}) }
			if tc.withdrawBeforeSeal {
				// Replace the underlying matcher before its independent seal check.
				require.NoError(t, withdraw())
			}
			if tc.finish {
				processor.CloseAfterCapture(ctx)
			} else if tc.abort {
				processor.Close()
			}
			manager.SendBatch()
			if tc.withdrawBeforeSeal || tc.abort {
				assert.EqualValues(t, 0, collector.ToProto(0).GetSelectedPacketProducts(), "withdrawn contributor must invalidate the assembled keyword decision on both packets at seal")
			} else {
				require.EqualValues(t, 2, collector.ToProto(0).GetSelectedPacketProducts())
			}
			if tc.disk {
				metrics := manager.GetDiskBufferMetrics()
				require.EqualValues(t, 1, metrics.TotalWrites)
				require.EqualValues(t, 1, metrics.PendingBatches)
			}
			if tc.withdrawBeforeSend {
				// Normal policy publication seals before it replaces ordinary rules.
				require.NoError(t, manager.ApplySelectionPolicy(withdraw))
			}
			if tc.expireBeforeSend {
				clock.Advance(at.Add(time.Minute))
			}
			stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 3)}
			manager.SetStream(stream)
			manager.ReleaseAdmission()
			if tc.lateResponse {
				respond := func(status string) {
					// Correlate to the second transaction, whose own selector survives.
					payload := []byte("SIP/2.0 " + status + "\r\n" +
						"From: <sip:alice@example.test>;tag=alice\r\nTo: <sip:bob@example.test>;tag=bob\r\n" +
						"Call-ID: second-sms\r\nCSeq: 1 MESSAGE\r\nVia: SIP/2.0/UDP peer;branch=z9hG4bK-second-sms\r\n" +
						"P-Asserted-Identity: <sip:second-sms@example.test>\r\nContent-Length: 0\r\n\r\n")
					require.True(t, tcp.HandleSIPMessageAt(payload, "second-sms", "198.51.100.2:5060", "192.0.2.1:5060", network.Reverse(), transport.Reverse(), at.Add(time.Second)))
					require.NoError(t, processor.DrainSIP(ctx))
					manager.SendBatch()
				}
				checkHunterLateSMSResponses(t, ctx, manager, collector, stream, respond, withdraw)
				return
			}
			require.NoError(t, manager.WaitDelivery(ctx))
			if tc.disk {
				require.EqualValues(t, 1, manager.GetDiskBufferMetrics().TotalReads)
			}
			if tc.withdrawBeforeSeal || tc.withdrawBeforeSend || tc.expireBeforeSend || tc.abort {
				if len(stream.sent) > 0 {
					for _, pkt := range (<-stream.sent).Packets {
						t.Errorf("sent a packet admitted only by a revoked multipart keyword decision: call=%q matched=%v assembly=%q", pkt.GetMetadata().GetSip().GetCallId(), pkt.GetMatchedFilterIds(), pkt.GetMetadata().GetSip().GetSms().GetAssembly().GetText())
					}
				}
				return
			}
			require.Len(t, stream.sent, 1)
			batch := <-stream.sent
			require.Len(t, batch.Packets, 2)
			for i, rule := range []*management.Filter{first, second} {
				pkt := batch.Packets[i]
				require.Equal(t, rule.Pattern, pkt.GetMetadata().GetSip().GetCallId())
				require.Equal(t, []string{rule.Id}, pkt.GetDirectMatchedFilterIds())
				require.Equal(t, "secret", pkt.GetMetadata().GetSip().GetSms().GetAssembly().GetText())
			}
		})
	}
}

// Each send has finished releasing its packet-owned group references before
// the next input. Only the controller's cached decision can qualify a response.
func checkHunterLateSMSResponses(t *testing.T, ctx context.Context, manager *forwarding.Manager, collector *stats.Collector, stream *queuedSelectionStream, respond func(string), withdraw func() error) {
	t.Helper()
	receive := func() *data.PacketBatch {
		t.Helper()
		var batch *data.PacketBatch
		select {
		case batch = <-stream.sent:
		case <-ctx.Done():
			t.Fatal("expected a batch at the recording stream")
		}
		require.Eventually(t, func() bool {
			snapshot, _ := collector.HoldingRegistry().Snapshot()
			for _, holder := range snapshot {
				if holder.Kind == data.PacketHoldingKind_PACKET_HOLDING_KIND_SENDER {
					return holder.Available && holder.PacketProducts == 0
				}
			}
			return false
		}, time.Second, time.Millisecond)
		return batch
	}
	originals := receive()
	require.Len(t, originals.Packets, 2)
	for _, original := range originals.Packets {
		require.Equal(t, "secret", original.GetMetadata().GetSip().GetSms().GetAssembly().GetText())
	}

	respond("180 Ringing")
	late := receive()
	require.Len(t, late.Packets, 1)
	require.EqualValues(t, 180, late.Packets[0].GetMetadata().GetSip().GetResponseCode())
	require.Equal(t, []string{"second"}, late.Packets[0].GetDirectMatchedFilterIds())

	// Seal another response while every contributor is current. PAUSE prevents
	// its final sender admission until just the first request's rule is removed.
	manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
	respond("183 Session Progress")
	require.EqualValues(t, 4, collector.ToProto(0).GetSelectedPacketProducts())
	require.NoError(t, manager.ApplySelectionPolicy(withdraw))
	respond("200 OK")
	assert.EqualValues(t, 4, collector.ToProto(0).GetSelectedPacketProducts(), "a fresh late response cannot reuse the withdrawn group")
	manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	require.NoError(t, manager.WaitDelivery(ctx))
	assert.EqualValues(t, 1, collector.GetSelectionRevalidationRejectedPacketProducts(), "the sealed 183 must be refused at final sender validation")
	for len(stream.sent) > 0 {
		for _, pkt := range (<-stream.sent).Packets {
			t.Errorf("sent late response %d under withdrawn multipart authority, matched=%v", pkt.GetMetadata().GetSip().GetResponseCode(), pkt.GetDirectMatchedFilterIds())
		}
	}
}

func TestFrozenMultipartDirectRuleCannotUseIncidentalCallOwner(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	direct := &management.Filter{Id: "direct", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}
	inherited := &management.Filter{Id: "inherited", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "bob"}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{direct, inherited}))
	h := &Hunter{applicationFilter: af}
	owner := sipretention.New(0, 0)
	env := &pipeline.PacketEnvelope{LocalSelection: &pipeline.LocalSelectionProof{
		Direct: pipeline.SelectionTokenSet{direct.Id: af.selectionFingerprints[direct.Id]},
		Owners: []pipeline.SelectionTokenSet{{inherited.Id: af.selectionFingerprints[inherited.Id]}},
	}}
	current, lease, err := h.FreezeMultipartSMSProof(env, false, owner)
	require.NoError(t, err)
	clear(env.LocalSelection.Direct)
	require.True(t, current(), "detached proof survives source envelope release")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{inherited}))
	require.False(t, current(), "the original direct match cannot borrow an incidental call match")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{direct, inherited}))
	require.False(t, current(), "recreating a filter cannot revive its original lifetime")
	lease.Release()
	require.Zero(t, owner.Snapshot().MetadataBytes)
}

func TestHunterMultipartOutputScope(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	h := &Hunter{config: Config{VoIPMode: true}, applicationFilter: af}
	require.True(t, h.CheckMultipartSMSOutput())
	for name, configure := range map[string]func(*Config){
		"events":          func(c *Config) { c.ForwardMode = "events" },
		"interception":    func(c *Config) { c.FilterPolicy.Owner = "li" },
		"learned rules":   func(c *Config) { c.LearnedRuntime = &learnedrules.Runtime{} },
		"remote media":    func(c *Config) { c.VoIPMediaPolicy = "processor" },
		"media rules":     func(c *Config) { c.MediaRules.Enabled = true },
		"media admission": func(c *Config) { c.MediaAdmission = &admissionintegration.Session{} },
	} {
		t.Run(name, func(t *testing.T) {
			other := &Hunter{config: h.config, applicationFilter: af}
			configure(&other.config)
			require.False(t, other.CheckMultipartSMSOutput())
		})
	}
}
