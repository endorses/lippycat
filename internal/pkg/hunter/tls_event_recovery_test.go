//go:build hunter || all

package hunter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestTLSEventPendingEarlierCustodyRefusedWithoutRelabeling(t *testing.T) {
	t.Run("generic profile", func(t *testing.T) { testTLSEventPendingEarlierCustody(t, false) })
	t.Run("dedicated selection v1", func(t *testing.T) { testTLSEventPendingEarlierCustody(t, true) })
}

func testTLSEventPendingEarlierCustody(t *testing.T, dedicated bool) {
	t.Helper()
	cfg := tlsEventHunterConfig()
	cfg.EventSpoolDir = t.TempDir()
	cfg.EventDeliveryProfile = "reliable"
	previousConfig := cfg
	if dedicated {
		cfg.OfflineFiles = []string{completedEventRecoveryPCAP(t)}
		previousConfig = cfg
	} else {
		previousConfig.TLSEvents = nil
	}
	old, err := New(eventFixtureConfig(t, previousConfig))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, old.Close()) })
	const session = "30313233343536373839616263646566"
	policy := old.eventSessionPolicy(session)
	if dedicated {
		encoded, err := json.Marshal(struct {
			TLS                        *TLSEventConfig
			NoFilterPolicy, CaptureBPF string
		}{old.config.TLSEvents, old.config.NoFilterPolicy, old.config.BPFFilter})
		require.NoError(t, err)
		base := eventconfig.ReplayActivityRevision + ":" + eventconfig.Default().Fingerprint()
		digest := sha256.Sum256(append([]byte(base+"\x00tls-completed-selection-v1\x00"), encoded...))
		policy.AnalysisFingerprint = "tls-completed-selection-v1:" + hex.EncodeToString(digest[:])
	}
	spool, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: cfg.EventSpoolDir}))
	require.NoError(t, err)
	require.NoError(t, spool.BindSessionPolicy(eventFixturePolicy(t, policy)))
	e := events.NewTLSEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: cfg.HunterID, ProducerSessionID: session, EventSequence: 1, EventID: events.DeliveryEventID(cfg.HunterID, session, 1), UID: "uid", Flow: events.FlowTuple{Protocol: 6, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 42000, DestinationPort: 18443}, CaptureScope: events.CaptureScopeFiltered})
	e.ServerName = "selected.test"
	batch, err := protoadapter.ToProtoBatch(cfg.HunterID, session, 1, []events.Event{e}, nil, 1)
	require.NoError(t, err)
	retention, err := spool.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, retention.Stored)
	saved := spool.Batches()[0]
	require.NoError(t, spool.Close())
	next, err := New(eventFixtureConfig(t, cfg))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, next.Close()) })
	next.ctx = context.Background()
	err = next.initializeEventForwarding()
	require.ErrorContains(t, err, "pending records use policy")
	reopened, err := eventspool.Open(eventFixtureSpoolConfig(t, eventspool.Config{Directory: cfg.EventSpoolDir}))
	require.NoError(t, err)
	defer func() { require.NoError(t, reopened.Close()) }()
	require.True(t, proto.Equal(saved, reopened.Batches()[0]))
	got, known := reopened.SessionPolicy()
	require.True(t, known)
	require.Equal(t, policy, got)
	require.NoError(t, reopened.BindSessionPolicy(policy))
	require.NoError(t, reopened.Ack(cfg.HunterID, session, 1))
	current := next.eventSessionPolicy("404142434445464748496a6b6c6d6e6f")
	require.NoError(t, reopened.BindSessionPolicy(current))
	got, known = reopened.SessionPolicy()
	require.True(t, known)
	require.Equal(t, current, got)
}

func completedEventRecoveryPCAP(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "event-recovery.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriterNanos(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	return path
}

func TestTLSEventPolicyBoundaryCannotSelectHistoricalPrefix(t *testing.T) {
	cfg := tlsEventHunterConfig()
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
	rule := httpSelectionFilter("unchanged-id", management.FilterType_FILTER_TLS_SNI, "selected.test")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	hello := selectorECHHello("selected.test")
	observe := func(port uint16, seq uint32, syn bool, payload []byte) {
		info, err := eventfixture.SSHSegment(true, layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 18443, Seq: seq, SYN: syn, ACK: !syn}, payload, time.Unix(6000, 0))
		require.NoError(t, err)
		require.NoError(t, h.eventRuntime.ObservePacket(eventanalysis.Source{NodeID: cfg.HunterID}, info))
	}
	observe(42000, 100, true, nil)
	observe(42000, 101, false, hello[:7])
	previousRuntime, previousSession := h.eventRuntime, h.eventForwarder.ProducerSessionID()
	done := make(chan error, 1)
	go func() {
		done <- h.ApplyPolicyChange(func() error {
			if err := af.UpdateFiltersChecked(nil); err != nil {
				return err
			}
			return af.UpdateFiltersChecked([]*management.Filter{rule})
		})
	}()
	timeout := time.NewTimer(3 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
waitBoundary:
	for {
		select {
		case err := <-done:
			require.NoError(t, err)
			break waitBoundary
		case <-timeout.C:
			h.cancel()
			<-done
			t.Fatal("TLS policy publication did not join the old producer")
		case <-ticker.C:
			for _, batch := range h.eventSpool.Batches() {
				require.NoError(t, h.eventSpool.Ack(batch.GetSourceNodeId(), batch.GetProducerSessionId(), batch.GetBatchSequence()))
			}
		}
	}
	require.NotSame(t, previousRuntime, h.eventRuntime)
	require.NotEqual(t, previousSession, h.eventForwarder.ProducerSessionID())
	require.True(t, h.tlsEventSelector.MatchTLSMessage(tlsEventInput()), "unchanged predicate still matches complete current metadata")
	observe(42000, 108, false, hello[7:])
	require.Zero(t, h.eventRuntime.Stats().TLSClientHelloCount, "replacement cannot complete an old-policy prefix")
	observe(42001, 100, true, nil)
	observe(42001, 101, false, hello)
	h.eventRuntime.EOF()
	require.NoError(t, h.eventDispatcher.Flush(context.Background()))
	var selected int
	for _, batch := range h.eventSpool.Batches() {
		for _, event := range batch.Events {
			if tls := event.GetTls(); tls != nil {
				selected++
				require.Equal(t, "selected.test", tls.ServerName)
			}
		}
	}
	require.Equal(t, 1, selected, "only a full new-generation hello may reach the event spool")
}
