package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func activeIdentityRuntime(t *testing.T, capacity int, ttl time.Duration) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	r, d, sink := testRuntime(t, 64)
	r.cfg.Flow.MaxEntries, r.cfg.Flow.IdleTimeout = capacity, ttl
	r.cfg.Connections.MaxFlows = 16
	r.cfg.Connections.IdleTimeout = 20 * time.Second
	require.NoError(t, r.Reset())
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	return r, d, sink
}

func TestConnectionOwnerPreservesUIDBeyondCachePressureAndExpiry(t *testing.T) {
	for _, mode := range []string{"capacity", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			r, d, sink := activeIdentityRuntime(t, 1, time.Second)
			at := time.Unix(50000, 0)
			source := Source{NodeID: "node", CaptureSource: "input"}
			require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{packet(at)}))
			if mode == "capacity" {
				noise := packet(at)
				noise.Metadata.SrcPort++
				require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{noise}))
				require.EqualValues(t, 1, r.identity.Stats().Evictions)
			} else {
				at = at.Add(time.Second)
				r.Expire(at)
				require.Zero(t, r.identity.Stats().Size)
			}
			before := r.identity.Stats().Lookups
			require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{packet(at)}))
			dns := uidScopeDNSOutput(t, d, sink)
			first, last := dns[0].Envelope(), dns[len(dns)-1].Envelope()
			require.Equal(t, first.UID, last.UID)
			require.Equal(t, first.CommunityID, last.CommunityID)
			require.Equal(t, before, r.identity.Stats().Lookups, "retained ownership does not refresh or pin the reuse cache")
			require.True(t, at.Equal(last.Timestamp))
			r.EOF()
			require.Zero(t, r.connections.Stats().IdentityGroups)
			require.NoError(t, d.Flush(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			found := false
			for _, event := range sink.events {
				if conn, ok := event.(events.ConnEvent); ok && conn.Envelope().Flow.SourcePort == 40000 {
					found = true
					require.Equal(t, first.UID, conn.Envelope().UID)
					require.EqualValues(t, 2, conn.OriginPackets)
				}
			}
			require.True(t, found)
		})
	}
}

func TestConnectionOwnerSharesUIDWithNewPhysicalMirrorAfterCacheEviction(t *testing.T) {
	r, d, sink := activeIdentityRuntime(t, 1, time.Minute)
	at := time.Unix(51000, 0)
	observe := func(iface string, noise bool) {
		facts := observationscope.Facts{NodeID: "node", CaptureEpoch: "capture", InterfaceName: iface, ObservationDomainKnown: true}
		source := Source{NodeID: "node", CaptureSource: iface, InterfaceName: iface, ObservationScope: associationObservationScope(t, facts)}
		p := packet(at)
		if noise {
			p.Metadata.SrcPort++
		}
		require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{p}))
	}
	observe("mirror-a", false)
	observe("mirror-a", true)
	require.EqualValues(t, 1, r.identity.Stats().Evictions)
	before := r.identity.Stats().Lookups
	observe("mirror-b", false)
	observe("mirror-a", false)
	dns := uidScopeDNSOutput(t, d, sink)
	require.Len(t, dns, 4)
	uid := dns[0].Envelope().UID
	require.Equal(t, uid, dns[2].Envelope().UID)
	require.Equal(t, uid, dns[3].Envelope().UID)
	require.Equal(t, before, r.identity.Stats().Lookups)
	r.EOF()
	require.NoError(t, d.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	counts := map[string]uint64{}
	for _, event := range sink.events {
		if conn, ok := event.(events.ConnEvent); ok && conn.Envelope().Flow.SourcePort == 40000 {
			require.Equal(t, uid, conn.Envelope().UID)
			counts[conn.Envelope().Provenance.InterfaceName] = conn.OriginPackets
		}
	}
	require.Equal(t, map[string]uint64{"mirror-a": 2, "mirror-b": 1}, counts)
}

func TestConnectionOwnerFinalRetirementReturnsToCachePolicy(t *testing.T) {
	r, d, sink := activeIdentityRuntime(t, 1, time.Second)
	at := time.Unix(52000, 0)
	source := Source{NodeID: "node"}
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{packet(at)}))
	r.EOF() // Existing legacy EOF retains the reuse cache.
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{packet(at)}))
	dns := uidScopeDNSOutput(t, d, sink)
	require.Equal(t, dns[0].Envelope().UID, dns[1].Envelope().UID)
	r.Expire(at.Add(20 * time.Second))
	require.Zero(t, r.connections.Stats().IdentityGroups)
	require.Zero(t, r.identity.Stats().Size)
	require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{packet(at.Add(20 * time.Second))}))
	dns = uidScopeDNSOutput(t, d, sink)
	require.NotEqual(t, dns[1].Envelope().UID, dns[2].Envelope().UID)
	require.Equal(t, dns[1].Envelope().CommunityID, dns[2].Envelope().CommunityID)
}
