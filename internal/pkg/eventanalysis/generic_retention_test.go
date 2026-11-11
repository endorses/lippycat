package eventanalysis

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func genericRetentionRuntime(t *testing.T, limit uint64) *Runtime {
	t.Helper()
	producer, err := events.NewLiveProducer("generic-retention")
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	policy.Reassembly = &eventconfig.ReassemblyPolicy{MaxRetainedBytes: limit}
	runtime, err := New(Config{Dispatcher: dispatcher, Policy: &policy})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(context.Background()))
	t.Cleanup(func() { runtime.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
	return runtime
}

func genericRetentionPacket(t *testing.T, r *Runtime, source Source, seq uint32, flags, payload string, at time.Time) {
	t.Helper()
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, flags, payload, at, 18025)))
	stats := r.ReassemblyRetentionStats()
	require.LessOrEqual(t, stats.Used, stats.Limit)
	require.LessOrEqual(t, stats.Peak, stats.Limit)
}

func TestGenericRetentionUnclassifiedPagesOwnedAcrossSources(t *testing.T) {
	r := genericRetentionRuntime(t, 1<<20)
	at := time.Unix(9000, 0)
	source := Source{NodeID: "queued", ProcessorNodeIDs: []string{"original-relay"}}
	genericRetentionPacket(t, r, source, 100, "S", "", at)
	before := r.ReassemblyRetentionStats().Used
	// No application bytes have been delivered and no SMTP hint exists yet.
	genericRetentionPacket(t, r, source, 110, "A", "pending", at)
	require.Greater(t, r.ReassemblyRetentionStats().Used-before, uint64(reassembly.PageRetentionBytes(1)))
	require.Len(t, r.activeTCPFlows, 1)
	for _, stream := range r.activeTCPFlows {
		require.Empty(t, stream.protocolHint)
	}
	genericRetentionPacket(t, r, Source{NodeID: "second"}, 100, "S", "", at)
	require.Len(t, r.activeTCPFlows, 2, "identical endpoints in independent sources share one ledger")
	require.Greater(t, r.ReassemblyRetentionStats().Used, before)
	require.Zero(t, r.HTTPRetentionStats().Used)
	require.Zero(t, r.DNSRetentionStats().Used)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.Equal(t, r.ReassemblyRetentionStats(), r.Stats().ReassemblyRetention)
}

func TestGenericRetentionAggregateRefusalPreservesOwnersAndFencesSuccessors(t *testing.T) {
	r := genericRetentionRuntime(t, 256<<10)
	at := time.Unix(9100, 0)
	first := Source{NodeID: "owner"}
	refused := Source{NodeID: "refused"}
	genericRetentionPacket(t, r, first, 100, "S", "", at)
	genericRetentionPacket(t, r, first, 101, "A", "MA", at)
	stats := r.ReassemblyRetentionStats()
	temporary := sourceContextReservation(refused, "") + uint64(len(events.CaptureScopeFull))
	held := stats.Limit - stats.Used - temporary - fixedConnectionBytes()/2
	require.True(t, r.framingRetention().reserve(held, "workspace"))
	genericRetentionPacket(t, r, refused, 101, "A", "MA", at)
	require.Positive(t, r.ReassemblyRetentionStats().WorkspaceRejected)
	require.Len(t, r.activeTCPFlows, 1)
	for _, s := range r.activeTCPFlows {
		require.False(t, s.integrityFailed)
		require.Equal(t, "MA", string(s.buffer))
	}
	r.framingRetention().release(held)
	genericRetentionPacket(t, r, refused, 103, "A", "IL", at)
	require.Len(t, r.activeTCPFlows, 1, "freed capacity must not admit refused midstream successors")
	genericRetentionPacket(t, r, refused, 300, "S", "", at)
	require.Len(t, r.activeTCPFlows, 2)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestGenericRetentionPageRefusalCannotRejoinMissingBytes(t *testing.T) {
	r := genericRetentionRuntime(t, 256<<10)
	source := Source{NodeID: "page-refusal"}
	at := time.Unix(9200, 0)
	genericRetentionPacket(t, r, source, 100, "S", "", at)
	before := r.ReassemblyRetentionStats()
	temporary := sourceContextReservation(source, "") + uint64(len(events.CaptureScopeFull))
	held := before.Limit - before.Used - temporary - uint64(reassembly.PageRetentionBytes(1))/2
	require.True(t, r.framingRetention().reserve(held, "workspace"))
	genericRetentionPacket(t, r, source, 110, "A", "pending", at)
	require.EqualValues(t, 1, r.ReassemblyRetentionStats().PagesRejected)
	r.framingRetention().release(held)
	genericRetentionPacket(t, r, source, 101, "A", "MAIL FROM:<alice@example.test>\r\n", at)
	for _, s := range r.activeTCPFlows {
		require.True(t, s.integrityFailed)
		require.Empty(t, s.buffer)
	}
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestGenericRetentionTerminalPathsReleaseFraming(t *testing.T) {
	for _, boundary := range []string{"eof", "reset", "close", "expiry", "overlap", "gap"} {
		t.Run(boundary, func(t *testing.T) {
			r := genericRetentionRuntime(t, 1<<20)
			at := time.Unix(9300, 0)
			source := Source{NodeID: fmt.Sprintf("terminal-%s", boundary)}
			genericRetentionPacket(t, r, source, 100, "S", "", at)
			genericRetentionPacket(t, r, source, 101, "A", "MA", at)
			require.Positive(t, r.ReassemblyRetentionStats().Used)
			switch boundary {
			case "eof":
				r.EOF()
			case "reset":
				require.NoError(t, r.Reset())
			case "close":
				r.Close()
			case "expiry":
				r.Expire(at.Add(6 * time.Minute))
			case "overlap":
				genericRetentionPacket(t, r, source, 101, "A", "XX", at)
				for _, stream := range r.activeTCPFlows {
					require.True(t, stream.integrityFailed)
					dnsRetentionCloseOne(t, r, stream)
				}
			case "gap":
				genericRetentionPacket(t, r, source, 110, "A", "pending", at)
				r.Expire(at.Add(6 * time.Minute))
			}
			require.Zero(t, r.ReassemblyRetentionStats().Used)
		})
	}
}

func TestGenericRetentionDoesNotReplaceDedicatedLegacyZeroProfiles(t *testing.T) {
	for _, http := range []bool{false, true} {
		r := genericRetentionRuntime(t, 1<<20)
		cfg := r.cfg
		if http {
			cfg.HTTP = httpSelectionProfile(nil)
		} else {
			cfg.DNS = &DNSConfig{}
		}
		dedicated, err := New(cfg)
		require.NoError(t, err)
		defer dedicated.Close()
		require.Nil(t, dedicated.framingRetention())
		require.Zero(t, dedicated.ReassemblyRetentionStats().Limit)
	}
}
