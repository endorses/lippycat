package eventanalysis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func genericHTTPWorkspace(t *testing.T) uint64 {
	t.Helper()
	n, err := HTTPFramingReservation(HTTPConfig{MaxHeaderBytes: maxReassembledApplicationBytes})
	require.NoError(t, err)
	return uint64(n)
}

func genericHTTPObserve(t *testing.T, r *Runtime, node string, reverse bool, seq uint32, flags, payload string) {
	t.Helper()
	require.NoError(t, r.ObservePacket(Source{NodeID: node}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, time.Unix(12000, 0))))
}

func genericHTTPStream(t *testing.T, r *Runtime, node string) *applicationStream {
	t.Helper()
	for key, stream := range r.activeTCPFlows {
		if strings.Contains(key.namespace, node) {
			return stream
		}
	}
	t.Fatalf("missing native stream for %s", node)
	return nil
}

func genericHTTPPending(t *testing.T, r *Runtime, node string) *applicationStream {
	t.Helper()
	genericHTTPObserve(t, r, node, false, 100, "S", "")
	genericHTTPObserve(t, r, node, true, 500, "SA", "")
	genericHTTPObserve(t, r, node, false, 101, "A", "GET /pending HTTP/1.1\r\nHost: captured.test\r\n\r\n")
	genericHTTPObserve(t, r, node, true, 501, "A", "HTTP/1.0 200 OK\r\nX-Captured: retained\r\n\r\nbody")
	stream := genericHTTPStream(t, r, node)
	require.NotNil(t, stream.httpControl)
	require.NotNil(t, stream.reverse)
	require.NotNil(t, stream.reverse.httpCloseBody)
	return stream
}

func TestGenericHTTPWorkspaceSharedAcrossSourcesAndDirections(t *testing.T) {
	workspace := genericHTTPWorkspace(t)
	r := genericRetentionRuntime(t, workspace+(512<<10))
	genericHTTPObserve(t, r, "first-http", false, 100, "S", "")
	require.Less(t, r.ReassemblyRetentionStats().Used, workspace, "unclassified native connections do not preallocate HTTP workspace")
	first := genericHTTPPending(t, r, "first-http")
	before := r.ReassemblyRetentionStats()
	require.GreaterOrEqual(t, before.Used, workspace)
	require.Less(t, before.Used, 2*workspace, "reverse HTTP state shares its owner's claim")
	require.Positive(t, first.httpControl.RetainedBytes())

	genericHTTPObserve(t, r, "second-http", false, 100, "S", "")
	genericHTTPObserve(t, r, "second-http", false, 101, "A", "GET /refused HTTP/1.1\r\n\r\n")
	second := genericHTTPStream(t, r, "second-http")
	require.True(t, second.integrityFailed)
	require.Nil(t, second.httpControl, "shared refusal precedes HTTP control construction")
	require.Equal(t, before.WorkspaceRejected+1, r.ReassemblyRetentionStats().WorkspaceRejected)
	require.False(t, first.integrityFailed)
	require.NotNil(t, first.reverse.httpCloseBody, "refusal cannot evict another source's admitted projection")
	require.LessOrEqual(t, r.ReassemblyRetentionStats().Used, r.ReassemblyRetentionStats().Limit)

	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	// A retired refusal must not leak the shared claim into a fresh generation.
	genericHTTPPending(t, r, "fresh-http")
	require.GreaterOrEqual(t, r.ReassemblyRetentionStats().Used, workspace)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestGenericHTTPWorkspaceRefusesBeforeControlAllocation(t *testing.T) {
	r := genericRetentionRuntime(t, 1<<20)
	genericHTTPObserve(t, r, "small-http", false, 100, "S", "")
	genericHTTPObserve(t, r, "small-http", false, 101, "A", "GET /refused HTTP/1.1\r\n\r\n")
	stream := onlyApplicationStream(t, r)
	require.Nil(t, stream.httpControl)
	require.True(t, stream.integrityFailed)
	require.EqualValues(t, 1, r.ReassemblyRetentionStats().WorkspaceRejected)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestGenericHTTPWorkspaceDoesNotChargeUnknownTCP(t *testing.T) {
	r := genericRetentionRuntime(t, 1<<20)
	genericRetentionPacket(t, r, Source{NodeID: "unknown"}, 100, "S", "", time.Unix(12000, 0))
	genericRetentionPacket(t, r, Source{NodeID: "unknown"}, 101, "A", "unclassified payload", time.Unix(12000, 0))
	stream := onlyApplicationStream(t, r)
	require.False(t, stream.integrityFailed)
	require.Nil(t, stream.httpControl)
	require.Zero(t, stream.retainedHTTPWorkspace)
	require.Zero(t, r.ReassemblyRetentionStats().WorkspaceRejected)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestGenericHTTPWorkspaceDoesNotDoubleChargeDedicatedProfile(t *testing.T) {
	cfg := aggregateHTTPProfile(t, 128<<10)
	r, d, sink := selectedHTTPRuntime(t, cfg)
	require.NoError(t, r.ObservePacket(Source{NodeID: "dedicated"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "GET /ok HTTP/1.1\r\nHost: dedicated.test\r\n\r\n", time.Unix(12000, 0), 18080)))
	stream := onlyApplicationStream(t, r)
	require.NotNil(t, stream.httpControl)
	require.Zero(t, stream.retainedHTTPWorkspace)
	require.GreaterOrEqual(t, r.HTTPRetentionStats().Used, r.httpWorkspace)
	require.Less(t, r.HTTPRetentionStats().Used, 2*r.httpWorkspace)
	require.Zero(t, r.HTTPRetentionStats().WorkspaceRejected)
	require.Len(t, selectedHTTPs(selectionEvents(t, r, d, sink)), 1)
	require.Zero(t, r.HTTPRetentionStats().Used)
}

func TestGenericHTTPWorkspaceReleasedByNativeTerminalPaths(t *testing.T) {
	for _, boundary := range []string{"eof", "expiry", "reset", "close", "conflict", "gap"} {
		t.Run(boundary, func(t *testing.T) {
			workspace := genericHTTPWorkspace(t)
			r := genericRetentionRuntime(t, workspace+(512<<10))
			stream := genericHTTPPending(t, r, "terminal-http")
			require.GreaterOrEqual(t, r.ReassemblyRetentionStats().Used, workspace)
			switch boundary {
			case "eof":
				r.EOF()
			case "expiry":
				r.Expire(time.Unix(12000, 0).Add(6 * time.Minute))
			case "reset":
				require.NoError(t, r.Reset())
			case "close":
				r.Close()
			case "conflict":
				genericHTTPObserve(t, r, "terminal-http", true, 501, "A", "X")
				require.True(t, stream.integrityFailed)
				require.Less(t, r.ReassemblyRetentionStats().Used, workspace, "integrity failure releases HTTP claims before native descriptor retirement")
				r.EOF()
			case "gap":
				genericHTTPObserve(t, r, "terminal-http", true, 1000, "A", "after gap")
				r.Expire(time.Unix(12000, 0).Add(6 * time.Minute))
			}
			require.Zero(t, r.ReassemblyRetentionStats().Used)
		})
	}
}

type genericHTTPAssignmentObserver struct {
	events.IdentityAssigner
	observe func(events.Event)
}

func (a *genericHTTPAssignmentObserver) Assign(event events.Event) events.Event {
	if a.observe != nil {
		a.observe(event)
	}
	return a.IdentityAssigner.Assign(event)
}

func genericWorkspaceProjectionRuntime(t *testing.T, limit uint64) (*Runtime, *genericHTTPAssignmentObserver) {
	t.Helper()
	producer, err := events.NewLiveProducer("http-workspace")
	require.NoError(t, err)
	observer := &genericHTTPAssignmentObserver{IdentityAssigner: producer}
	d, err := events.NewDispatcher(events.Config{QueueSize: 32, SinkQueueSize: 32, Producer: observer})
	require.NoError(t, err)
	policy := eventconfig.Default()
	policy.Inventory.Enabled = false
	policy.Reassembly = &eventconfig.ReassemblyPolicy{MaxRetainedBytes: limit}
	r, err := New(Config{Dispatcher: d, Policy: &policy})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, d.Register(sink))
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	return r, observer
}

func TestGenericHTTPWorkspaceRetainedThroughSynchronousEOFProjection(t *testing.T) {
	workspace := genericHTTPWorkspace(t)
	r, observer := genericWorkspaceProjectionRuntime(t, workspace+(512<<10))
	genericHTTPPending(t, r, "projection-http")
	var responses int
	var usedAtResponse uint64
	observer.observe = func(event events.Event) {
		if response, ok := event.(events.HTTPEvent); ok && response.StatusCode == 200 {
			responses++
			usedAtResponse = r.ReassemblyRetentionStats().Used
		}
	}
	r.EOF()
	require.Equal(t, 1, responses)
	require.GreaterOrEqual(t, usedAtResponse, workspace, "EOF metadata remains charged throughout synchronous dispatch admission")
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}
