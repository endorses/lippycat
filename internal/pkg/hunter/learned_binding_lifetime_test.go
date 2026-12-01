//go:build all

package hunter

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestHunterQueuedLearnedBindingCannotReviveAfterIdenticalReadd(t *testing.T) {
	for _, disk := range []bool{false, true} {
		for _, direct := range []bool{false, true} {
			t.Run(map[bool]string{false: "memory/", true: "disk/"}[disk]+map[bool]string{false: "reference-only", true: "direct"}[direct], func(t *testing.T) {
				registry, err := core.NewRegistry(core.Adapter{ID: "diagnostic", Version: 1, Validate: func(core.Binding) error { return nil }, Authorize: func(core.Binding) error { return nil }})
				require.NoError(t, err)
				runtime, err := core.NewRuntime(core.Config{ProcessorID: "central", HunterID: "edge", Domains: []core.DomainID{1}, Registry: registry, MaxRules: 4, MaxBytes: 8192, MaxEndpoints: 4, MaxEndpointsPerRule: 1, MaxSubscribers: 2, SubscriptionBuffer: 2, MaxLifetime: time.Minute}, map[string]core.DomainID{"eth0": 1}, 2, nil)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, runtime.Store.Close()) })
				session := core.Session{ProcessorID: "central", Generation: 1}
				control, err := runtime.Store.StartSession("central", session)
				require.NoError(t, err)
				at := time.Now()
				rule := core.Binding{ID: "binding", Revision: 1, Session: session, AdapterID: "diagnostic", ContextVersion: 1, Subject: core.Subject{ID: "test", Incarnation: "1"}, AttributionContext: "diagnostic", Intents: []core.IntentRef{{ID: "observation", Revision: 1}}, Scope: []core.Scope{{HunterID: "edge", Domain: 1}}, Selectors: []core.Selector{{Domain: 1, Address: netip.MustParseAddr("192.0.2.10"), Port: 16384, Protocol: core.UDP}}, Context: []byte("diagnostic/v1"), NotBefore: at.Add(-time.Second), ExpiresAt: at.Add(30 * time.Second)}
				require.NoError(t, runtime.Store.ApplySnapshot(control, 1, []core.Binding{rule}))
				af, err := NewApplicationFilter(nil)
				require.NoError(t, err)
				t.Cleanup(af.Close)
				if direct {
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "original-ip", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10"}}))
				}
				pool := payloadbudget.New(16 << 10)
				h := &Hunter{config: Config{HunterID: "edge", LearnedRuntime: runtime}, applicationFilter: af, forwardingPayloadPool: pool}
				ctx, cancel := context.WithCancel(t.Context())
				cfg := forwarding.Config{BatchSize: 8, DeferAdmission: true, HunterID: "edge", ValidateCaptureSelection: h.captureSelectionAllowed, ForwardingPayloadPool: pool}
				queue := make(chan *pipeline.PacketBatch, 1)
				if disk {
					cfg.DiskBufferEnabled, cfg.DiskBufferDir, cfg.DiskBufferMaxSize = true, t.TempDir(), 1<<20
					queue = make(chan *pipeline.PacketBatch)
				}
				collector := stats.New()
				m := forwarding.New(cfg, collector, nil, ctx, queue)
				t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
				m.SetApplicationFilter(af)
				original := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
				original.Metadata().Timestamp = at
				produce := func() {
					env, err := h.learnedCaptureEnvelope(capture.PacketInfo{Packet: original, Interface: "eth0", LinkType: layers.LinkTypeRaw})
					require.NoError(t, err)
					require.NotNil(t, env)
					require.NotZero(t, env.LocalSelection.LearnedBindings)
					borrowed := env.LearnedCaptureEvidence
					require.NotNil(t, borrowed)
					_, err = m.AddObservedPacket(env)
					require.NoError(t, err)
					require.NotSame(t, borrowed, env.LearnedCaptureEvidence)
					m.SendBatch()
				}
				produce()
				require.NoError(t, runtime.Store.ApplySnapshot(control, 2, nil))
				require.NoError(t, runtime.Store.ApplySnapshot(control, 3, []core.Binding{rule}))
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 2)}
				m.SetStream(stream)
				m.ReleaseAdmission()
				receive := func() *data.CapturedPacket {
					select {
					case batch := <-stream.sent:
						require.Len(t, batch.Packets, 1)
						return batch.Packets[0]
					case <-time.After(2 * time.Second):
						t.Fatal("selected original did not reach active transport")
						return nil
					}
				}
				if direct {
					packet := receive()
					require.Nil(t, packet.LearnedCaptureEvidence)
					require.Equal(t, []string{"original-ip"}, packet.DirectMatchedFilterIds)
					require.Empty(t, packet.InheritedMatchedFilterIds)
				} else {
					require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, 2*time.Second, time.Millisecond)
					require.Empty(t, stream.sent)
				}
				produce()
				require.NotNil(t, receive().LearnedCaptureEvidence)
				require.Eventually(t, func() bool { return pool.Snapshot().Bytes == 0 }, 2*time.Second, time.Millisecond)
			})
		}
	}
}

func TestMixedLearnedHunterRechecksCallOwnershipAtTransport(t *testing.T) {
	for _, tier := range []string{"memory", "disk"} {
		for _, update := range []string{"unrelated", "competing", "equivalent"} {
			t.Run(tier+"/"+update, func(t *testing.T) {
				h := &Hunter{config: Config{
					HunterID: "edge", Interfaces: []string{"capture0"}, VoIPMode: true, VoIPMediaPolicy: "processor",
					MediaRules: mediarules.Settings{ProcessorID: "receiver"}, TLSEnabled: true, TLSCertFile: "certificate", TLSKeyFile: "key",
					LearnedAdapters: []core.Adapter{reliableGrantDiagnosticAdapter()},
				}}
				require.NoError(t, h.configureMediaRules())
				t.Cleanup(func() { require.NoError(t, h.closeMediaRules()) })
				original := currentMediaRule()
				control, err := h.mediaRules.store.StartSession("receiver", original.Session)
				require.NoError(t, err)
				diagnostic := core.Binding{
					ID: "diagnostic", Session: original.Session, Revision: 1, AdapterID: "diagnostic", ContextVersion: 1,
					Subject: core.Subject{ID: "device", Incarnation: "one"}, AttributionContext: "diagnostic",
					Intents: []core.IntentRef{{ID: "diagnostic-request", Revision: 1}}, Scope: []core.Scope{{HunterID: "edge"}},
					Selectors: []core.Selector{{Address: original.Endpoints[0].Key.Addr, Port: original.Endpoints[0].Key.Port, Protocol: core.UDP}},
					Context:   []byte("diagnostic-v1"), NotBefore: original.NotBefore, ExpiresAt: original.ExpiresAt,
				}
				require.NoError(t, h.mediaRules.store.Core().ApplySnapshot(control, 1, []core.Binding{mediarules.ToBinding(original), diagnostic}))
				raw := mediaRuleTestPacket(t)
				raw.Metadata().Timestamp = time.Now()
				info := capture.PacketInfo{Packet: raw, Interface: "capture0", LinkType: layers.LinkTypeRaw}
				filter, err := NewApplicationFilter(nil)
				require.NoError(t, err)
				t.Cleanup(filter.Close)
				h.applicationFilter = filter
				cfg := forwarding.Config{HunterID: "edge", BatchSize: 8, DeferAdmission: true, ValidateCaptureSelection: h.captureSelectionAllowed, ValidateRemoteMedia: h.remoteMediaSelectionCurrent}
				queue := make(chan *pipeline.PacketBatch, 1)
				if tier == "disk" {
					cfg.DiskBufferEnabled, cfg.DiskBufferDir, cfg.DiskBufferMaxSize = true, t.TempDir(), 1<<20
					queue = make(chan *pipeline.PacketBatch)
				}
				ctx, cancel := context.WithCancel(t.Context())
				manager := forwarding.New(cfg, stats.New(), nil, ctx, queue)
				t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
				manager.SetApplicationFilter(filter)
				packet, err := h.learnedCaptureEnvelope(info)
				require.NoError(t, err)
				require.NotNil(t, packet)
				require.Equal(t, original.Call.FilterIDs, packet.InheritedMatchedFilterIDs)
				_, err = manager.AddObservedPacket(packet)
				require.NoError(t, err)
				manager.SendBatch()
				other := currentMediaRule()
				other.ID, other.Call.CallID, other.Revision = "other", "another-call", 2
				other.Call.FilterIDs = []string{"another-filter"}
				if update == "unrelated" {
					other.Endpoints[0].Key.Port++
				} else if update == "equivalent" {
					other = original
					other.ID = "a-new-equivalent"
					other.Revision = 2
				}
				require.NoError(t, h.mediaRules.store.ApplyDelta(control, 2, []mediarules.Rule{other}, nil))
				_, unique := h.mediaRules.ResolveMedia(raw, "capture0")
				require.Equal(t, update != "competing", unique)
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
				manager.SetStream(stream)
				manager.ReleaseAdmission()
				select {
				case batch := <-stream.sent:
					require.Len(t, batch.Packets, 1)
					out := batch.Packets[0]
					require.Equal(t, raw.Data(), out.Data)
					require.Len(t, out.GetLearnedCaptureEvidence().GetCandidates(), 2, "both original forensic references remain valid")
					if update == "competing" {
						require.Empty(t, out.InheritedMatchedFilterIds)
						require.Empty(t, out.MatchedFilterIds)
						require.Nil(t, out.GetMetadata().GetSip())
					} else {
						require.Equal(t, original.Call.FilterIDs, out.InheritedMatchedFilterIds)
						require.Equal(t, original.Call.CallID, out.GetMetadata().GetSip().GetCallId())
					}
				case <-time.After(2 * time.Second):
					t.Fatal("the independent diagnostic observation did not reach transport")
				}
			})
		}
	}
}
