//go:build hunter || all

package hunter

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func closeDNSEventPipeline(t *testing.T, h *Hunter) {
	t.Helper()
	if h.eventRuntime != nil {
		h.eventRuntime.Close()
	}
	if h.eventDispatcher != nil {
		require.NoError(t, h.eventDispatcher.Close(context.Background()))
	}
	if h.eventSpool != nil {
		require.NoError(t, h.eventSpool.Close())
	}
}
func TestDNSEventRecoveryBindsCompletedProfileAndCurrentPolicy(t *testing.T) {
	for _, drained := range []bool{false, true} {
		for _, change := range []string{"unchanged", "previous TCP framing", "ports", "UDP only", "sessions", "retained bytes", "empty policy", "BPF", "analysis policy", "query limits"} {
			t.Run(change+map[bool]string{false: " pending", true: " drained"}[drained], func(t *testing.T) {
				cfg := dnsEventHunterConfig()
				cfg.EventSpoolDir = t.TempDir()
				cfg.EventDeliveryProfile = "reliable"
				if change == "previous TCP framing" {
					cfg.OfflineFiles = []string{completedEventRecoveryPCAP(t)}
				}
				old, err := New(eventFixtureConfig(t, cfg))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, old.Close()) })
				const session = "30313233343536373839616263646566"
				policy := old.eventSessionPolicy(session)
				if change == "previous TCP framing" {
					base := eventconfig.ReplayActivityRevision + ":" + old.config.EventAnalysis.Fingerprint()
					encoded, err := json.Marshal(struct {
						DNS                        *DNSEventConfig
						NoFilterPolicy, CaptureBPF string
					}{old.config.DNSEvents, old.config.NoFilterPolicy, old.config.BPFFilter})
					require.NoError(t, err)
					digest := sha256.Sum256(append([]byte(base+"\x00dns-completed-selection-v1\x00"), encoded...))
					policy.AnalysisFingerprint = "dns-completed-selection-v1:" + hex.EncodeToString(digest[:])
				}
				spool, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: cfg.EventSpoolDir}))
				require.NoError(t, err)
				require.NoError(t, spool.BindSessionPolicy(eventFixturePolicy(t, policy)))
				e := events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: cfg.HunterID, ProducerSessionID: session, EventSequence: 1, EventID: events.DeliveryEventID(cfg.HunterID, session, 1), UID: "uid", Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 42000, DestinationPort: 18053}, CaptureScope: events.CaptureScopeFiltered})
				e.Query = "selected.test"
				batch, err := protoadapter.ToProtoBatch(cfg.HunterID, session, 1, []events.Event{e}, nil, 1)
				require.NoError(t, err)
				retention, err := spool.Enqueue(batch)
				require.NoError(t, err)
				require.True(t, retention.Stored)
				saved := spool.Batches()[0]
				if drained {
					require.NoError(t, spool.Ack(cfg.HunterID, session, 1))
				}
				require.NoError(t, spool.Close())
				cfg.DNSEvents = dnsEventConfigFixture()
				switch change {
				case "ports":
					cfg.DNSEvents.Ports = []uint16{28053}
				case "UDP only":
					cfg.DNSEvents.UDPOnly = true
				case "sessions":
					cfg.DNSEvents.MaxSessions = 4
				case "retained bytes":
					cfg.DNSEvents.MaxRetainedBytes = 64 << 20
				case "empty policy":
					cfg.NoFilterPolicy = "allow"
				case "BPF":
					cfg.BPFFilter = "udp port 18053"
				case "query limits":
					p := old.config.EventAnalysis.Clone()
					p.DNS.QueryCorrelation.MaxPending++
					cfg.EventAnalysis = &p
				case "analysis policy":
					p := old.config.EventAnalysis.Clone()
					dns := p.EffectiveDNS()
					dns.Threshold += .1
					p.DNS = &dns
					cfg.EventAnalysis = &p
				}
				next, err := New(eventFixtureConfig(t, cfg))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, next.Close()) })
				next.ctx = context.Background()
				err = next.initializeEventForwarding()
				if change != "unchanged" && !drained {
					require.ErrorContains(t, err, "pending records use policy")
					reopened, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: cfg.EventSpoolDir}))
					require.NoError(t, err)
					require.True(t, proto.Equal(saved, reopened.Batches()[0]))
					got, ok := reopened.SessionPolicy()
					require.True(t, ok)
					require.Equal(t, policy, got)
					require.NoError(t, reopened.Close())
					return
				}
				require.NoError(t, err)
				defer closeDNSEventPipeline(t, next)
				_, gotSession, _, _, err := next.eventSpool.RecoveryState()
				require.NoError(t, err)
				if change == "unchanged" {
					require.Equal(t, session, gotSession)
				} else {
					require.NotEqual(t, session, gotSession)
				}
			})
		}
	}
}
func TestDNSEventPolicyBoundaryCannotJoinUnfinishedWireMessage(t *testing.T) {
	cfg := dnsEventHunterConfig()
	cfg.EventSpoolDir = t.TempDir()
	cfg.EventDeliveryProfile = "memory_only"
	h, err := New(eventFixtureConfig(t, cfg))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	h.ctx, h.cancel = context.WithCancel(context.Background())
	t.Cleanup(h.cancel)
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() { closeDNSEventPipeline(t, h) })
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetSourceID(cfg.HunterID))
	h.applicationFilter = af
	rule := httpSelectionFilter("selected", management.FilterType_FILTER_DNS_DOMAIN, "selected.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	message := &layers.DNS{ID: 1, Questions: []layers.DNSQuestion{{Name: []byte("selected.test"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, message))
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(buf.Bytes())))
	frame = append(frame, buf.Bytes()...)
	observe := func(seq uint32, payload []byte) {
		info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: 42000, DstPort: 18053, Seq: seq, ACK: true}, payload, time.Unix(6000, 0))
		require.NoError(t, err)
		require.NoError(t, h.eventRuntime.ObservePacket(eventanalysis.Source{NodeID: cfg.HunterID}, info))
	}
	observe(101, frame[:3])
	oldRuntime := h.eventRuntime
	oldSession := h.eventForwarder.ProducerSessionID()
	done := make(chan error, 1)
	go func() {
		done <- h.ApplyPolicyChange(func() error {
			return af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("replacement", management.FilterType_FILTER_DNS_DOMAIN, "*.test")})
		})
	}()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	var boundaryErr error
waitBoundary:
	for {
		select {
		case boundaryErr = <-done:
			break waitBoundary
		case <-timeout.C:
			h.cancel()
			boundaryErr = <-done
			t.Fatalf("policy boundary did not drain: %v", boundaryErr)
		case <-ticker.C:
			for _, batch := range h.eventSpool.Batches() {
				require.NoError(t, h.eventSpool.Ack(batch.GetSourceNodeId(), batch.GetProducerSessionId(), batch.GetBatchSequence()))
			}
		}
	}
	require.NoError(t, boundaryErr)
	require.NotSame(t, oldRuntime, h.eventRuntime)
	require.NotEqual(t, oldSession, h.eventForwarder.ProducerSessionID())
	current := dnsEventInput()
	current.Domains = []string{"selected.test"}
	require.True(t, h.dnsEventSelector.MatchDNSMessage(current), "replacement policy must still select the message if an old prefix were incorrectly joined")
	observe(104, frame[3:])
	h.eventRuntime.EOF()
	require.NoError(t, h.eventDispatcher.Flush(context.Background()))
	for _, batch := range h.eventSpool.Batches() {
		for _, event := range batch.Events {
			require.Nil(t, event.GetDns(), "replacement runtime cannot complete old DNS prefix")
		}
	}
}

func TestHunterEventDNSIdleExpiryUsesLiveObservationClock(t *testing.T) {
	var elapsed atomic.Int64
	cfg := dnsEventHunterConfig()
	cfg.DNSEvents.Ports = []uint16{53}
	cfg.EventSpoolDir = t.TempDir()
	cfg.EventDeliveryProfile = "memory_only"
	cfg.LiveObservationNow = func() time.Time { return time.Unix(10000+elapsed.Load(), 0) }
	h, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	h.PrepareRunContext(t.Context())
	require.NoError(t, h.initializeEventForwarding())
	t.Cleanup(func() { closeDNSEventPipeline(t, h) })

	query := sharedDNSSelectionWire(t, "clock.test")
	packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.53", 40000, 53, query, time.Unix(100, 0))
	require.NoError(t, err)
	require.NoError(t, h.eventRuntime.ObservePacket(eventanalysis.Source{NodeID: cfg.HunterID}, packet))
	require.EqualValues(t, 1, h.eventRuntime.Stats().DNSQueries.Entries)
	elapsed.Store(3600)
	// The worker wakes on its ordinary ticker. Only the injected elapsed time
	// has crossed the correlation lifetime; no second packet drives expiry.
	require.Eventually(t, func() bool { return h.eventRuntime.Stats().DNSQueries.Entries == 0 }, 5*time.Second, 20*time.Millisecond)
}
