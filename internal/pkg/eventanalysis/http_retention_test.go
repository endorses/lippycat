package eventanalysis

import (
	"context"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func aggregateHTTPProfile(t *testing.T, extra uint64) *HTTPConfig {
	t.Helper()
	c := httpSelectionProfile(nil)
	n, err := HTTPFramingReservation(*c)
	require.NoError(t, err)
	c.MaxRetainedBytes = uint64(n) + extra
	return c
}
func TestHTTPRetentionBudgetExactBoundsAndOverflow(t *testing.T) {
	b := &httpRetentionBudget{stats: HTTPRetentionStats{Limit: 10}}
	require.True(t, b.reserve(10, "buffer"))
	require.False(t, b.reserve(1, "metadata"))
	require.False(t, b.reserve(math.MaxUint64, "workspace"))
	require.EqualValues(t, 10, b.snapshot().Used)
	require.EqualValues(t, 10, b.snapshot().Peak)
	require.EqualValues(t, 2, b.snapshot().Rejected)
	b.release(10)
	require.Zero(t, b.snapshot().Used)
	require.False(t, b.ReservePages(-1, nil))
	require.EqualValues(t, 1, b.snapshot().PagesRejected)
}
func TestHTTPRetentionAggregatesSourcesAndReleasesEOFResetAndClose(t *testing.T) {
	cfg := aggregateHTTPProfile(t, 1<<20)
	cfg.MaxRetainedBytes *= 2
	r, d, s := selectedHTTPRuntime(t, cfg)
	at := time.Unix(5000, 0)
	for i := 0; i < 3; i++ {
		require.NoError(t, r.ObservePacket(Source{NodeID: fmt.Sprintf("source%d", i)}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "GET /partial", at, 18080)))
	}
	require.Len(t, r.activeTCPFlows, 2)
	stats := r.HTTPRetentionStats()
	require.Positive(t, stats.Used)
	require.LessOrEqual(t, stats.Used, stats.Limit)
	require.Positive(t, stats.WorkspaceRejected)
	r.EOF()
	require.Zero(t, r.HTTPRetentionStats().Used)
	require.Equal(t, stats.Peak, r.HTTPRetentionStats().Peak)
	require.Equal(t, stats.Rejected, r.HTTPRetentionStats().Rejected)
	require.NoError(t, r.Reset())
	require.NoError(t, r.ObservePacket(Source{NodeID: "reopen"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "GET /ok HTTP/1.1\r\n\r\n", at, 18080)))
	require.Positive(t, r.HTTPRetentionStats().Used)
	r.Close()
	require.Zero(t, r.HTTPRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	s.mu.Lock()
	defer s.mu.Unlock()
	require.Len(t, selectedHTTPs(s.events), 1)
}
func TestHTTPRetentionRefusesWorkspaceBeforeConnectionAllocation(t *testing.T) {
	cfg := httpSelectionProfile(nil)
	cfg.MaxRetainedBytes = 1
	require.Error(t, cfg.Validate())
	workspace, err := HTTPFramingReservation(*cfg)
	require.NoError(t, err)
	cfg.MaxRetainedBytes = uint64(workspace) + httpFixedConnectionBytes()
	r, _, _ := selectedHTTPRuntime(t, cfg)
	require.NoError(t, r.ObservePacket(Source{NodeID: "small"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "GET / HTTP/1.1\r\n\r\n", time.Unix(5100, 0), 18080)))
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.HTTPRetentionStats().Used)
	require.Positive(t, r.HTTPRetentionStats().WorkspaceRejected)
}
func TestHTTPRetentionFragmentMarksRefuseBeforeCopyAndCannotResume(t *testing.T) {
	cfg := aggregateHTTPProfile(t, 32<<10)
	r, d, s := selectedHTTPRuntime(t, cfg)
	at := time.Unix(5200, 0)
	seq := uint32(101)
	var stopped *applicationStream
	for i, b := range []byte("GET /" + strings.Repeat("a", 1000)) {
		require.NoError(t, r.ObservePacket(Source{NodeID: "fragments"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, "A", string(b), at.Add(time.Duration(i)*time.Nanosecond), 18080)))
		seq++
		for _, stream := range r.activeTCPFlows {
			if stream.integrityFailed {
				stopped = stream
			}
		}
		if stopped != nil {
			break
		}
	}
	require.NotNil(t, stopped)
	require.Empty(t, stopped.buffer)
	require.Nil(t, stopped.marks)
	require.Positive(t, r.HTTPRetentionStats().MetadataRejected)
	require.Positive(t, r.HTTPRetentionStats().Used, "generation descriptor/workspace remains owned until retirement")
	require.NoError(t, r.ObservePacket(Source{NodeID: "fragments"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, "A", "GET /forged HTTP/1.1\r\n\r\n", at, 18080)))
	require.Empty(t, selectedHTTPs(selectionEvents(t, r, d, s)))
	require.Zero(t, r.HTTPRetentionStats().Used)
}
func TestHTTPRetentionQueuedPagesShareBudgetAndOwnContext(t *testing.T) {
	cfg := aggregateHTTPProfile(t, 128<<10)
	r, d, s := selectedHTTPRuntime(t, cfg)
	at := time.Unix(5300, 0)
	source := Source{NodeID: "queued", ProcessorNodeIDs: []string{"original-relay"}}
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", at, 18080)))
	baseline := r.HTTPRetentionStats().Used
	rest := " / HTTP/1.1\r\nHost: captured.test\r\n\r\n"
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 104, 0, "A", rest, at, 18080)))
	require.GreaterOrEqual(t, r.HTTPRetentionStats().Used-baseline, uint64(reassembly.PageRetentionBytes(1)))
	source.ProcessorNodeIDs[0] = "mutated-relay"
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "GET", at, 18080)))
	got := selectedHTTPs(selectionEvents(t, r, d, s))
	require.Len(t, got, 1)
	require.Equal(t, []string{"original-relay"}, got[0].Envelope().Provenance.ProcessorNodeIDs)
	require.Zero(t, r.HTTPRetentionStats().Used)
}
func TestHTTPRetentionDedicatedProfileDoesNotRetainOtherProtocols(t *testing.T) {
	r, d, s := selectedHTTPRuntime(t, aggregateHTTPProfile(t, 128<<10))
	require.NoError(t, r.ObservePacket(Source{NodeID: "outside"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "MAIL FROM:<test@example.test>\r\n", time.Unix(5400, 0), 25)))
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.HTTPRetentionStats().Used)
	all := selectionEvents(t, r, d, s)
	require.NotEmpty(t, all)
	for _, e := range all {
		require.NotEqual(t, events.KindSMTP, e.Kind())
	}
}

func TestHTTPRetentionWorkspaceRefusalPreservesOwnersButRequiresFreshAdmission(t *testing.T) {
	cfg := aggregateHTTPProfile(t, 128<<10)
	cfg.MaxRetainedBytes *= 2
	r, d, s := selectedHTTPRuntime(t, cfg)
	at := time.Unix(5500, 0)
	observe := func(node string, seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(Source{NodeID: node}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, flags, payload, at, 18080)))
	}
	for _, node := range []string{"first", "second", "refused"} {
		observe(node, 101, "A", "GET /")
	}
	require.Len(t, r.activeTCPFlows, 2)
	require.True(t, r.httpRequireSYN)
	observe("first", 106, "A", "ok HTTP/1.1\r\n\r\n")
	var first *applicationStream
	for key, stream := range r.activeTCPFlows {
		if strings.Contains(key.namespace, "first") {
			first = stream
		}
	}
	require.NotNil(t, first)
	r.mu.Lock()
	retired := r.tcpAssembler.CloseStream(first.netFlow, first.tcpFlow, first.flowKey.namespace)
	r.mu.Unlock()
	require.True(t, retired)
	require.Len(t, r.activeTCPFlows, 1)
	observe("refused", 106, "A", "GET /forged HTTP/1.1\r\n\r\n")
	require.Len(t, r.activeTCPFlows, 1, "freed capacity cannot silently resynchronize refused midstream bytes")
	observe("refused", 300, "S", "")
	observe("refused", 301, "A", "GET /fresh HTTP/1.1\r\n\r\n")
	got := selectedHTTPs(selectionEvents(t, r, d, s))
	require.Len(t, got, 2)
	require.Equal(t, "/ok", got[0].URI)
	require.Equal(t, "/fresh", got[1].URI)
	require.Zero(t, r.HTTPRetentionStats().Used)
}

func TestHTTPRetentionPageRefusalFencesGenerationBeforeQueuedCopy(t *testing.T) {
	cfg := aggregateHTTPProfile(t, 128<<10)
	r, d, s := selectedHTTPRuntime(t, cfg)
	at := time.Unix(5600, 0)
	source := Source{NodeID: "page-refusal"}
	observe := func(seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, flags, payload, at, 18080)))
	}
	observe(100, "S", "")
	before := r.HTTPRetentionStats()
	temporary := sourceContextReservation(source, "") + uint64(len(events.CaptureScopeFull))
	// Another logical owner occupies all remaining bytes except the context
	// preflight and less than one native page. Queue admission must refuse.
	held := before.Limit - before.Used - temporary - uint64(reassembly.PageRetentionBytes(1))/2
	require.True(t, r.httpRetention.reserve(held, "workspace"))
	observe(104, "A", " / HTTP/1.1\r\n\r\n")
	require.EqualValues(t, 1, r.HTTPRetentionStats().PagesRejected)
	for _, stream := range r.activeTCPFlows {
		require.True(t, stream.integrityFailed)
		require.Empty(t, stream.buffer)
	}
	r.httpRetention.release(held)
	observe(101, "A", "GET /forged HTTP/1.1\r\n\r\n")
	require.Empty(t, selectedHTTPs(selectionEvents(t, r, d, s)))
	require.Zero(t, r.HTTPRetentionStats().Used)
}

func TestHTTPRetentionConsumedSlotsClearContextsAndReuseChargedCapacity(t *testing.T) {
	r, _, _ := selectedHTTPRuntime(t, aggregateHTTPProfile(t, 128<<10))
	at := time.Unix(5700, 0)
	seq := uint32(101)
	payload := "GET /ok HTTP/1.1\r\n\r\n"
	var used uint64
	for i := 0; i < 20; i++ {
		require.NoError(t, r.ObservePacket(Source{NodeID: "reuse", ProcessorNodeIDs: []string{"relay"}}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, seq, 0, "A", payload, at, 18080)))
		seq += uint32(len(payload))
		for _, stream := range r.activeTCPFlows {
			require.Empty(t, stream.buffer)
			for _, mark := range stream.marks[:cap(stream.marks)] {
				require.Equal(t, reassemblyMark{}, mark)
			}
		}
		if i == 0 {
			used = r.HTTPRetentionStats().Used
		} else {
			require.Equal(t, used, r.HTTPRetentionStats().Used, "empty reusable storage must neither leak context references nor lose its charge")
		}
	}
	r.EOF()
	require.Zero(t, r.HTTPRetentionStats().Used)
}

func TestHTTPRetentionMetadataFailureFencesUnknownExistingOwners(t *testing.T) {
	r, d, s := selectedHTTPRuntime(t, aggregateHTTPProfile(t, 32<<10))
	at := time.Unix(5800, 0)
	require.NoError(t, r.ObservePacket(Source{NodeID: "existing"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "GET /", at, 18080)))
	hostile := Source{NodeID: "other", ProcessorNodeIDs: []string{strings.Repeat("x", 1<<20)}}
	require.NoError(t, r.ObservePacket(hostile, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", "x", at, 18080)))
	require.True(t, r.httpRequireSYN)
	require.Positive(t, r.HTTPRetentionStats().MetadataRejected)
	for _, stream := range r.activeTCPFlows {
		require.True(t, stream.integrityFailed)
	}
	require.NoError(t, r.ObservePacket(Source{NodeID: "existing"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 106, 0, "A", "forged HTTP/1.1\r\n\r\n", at, 18080)))
	require.Empty(t, selectedHTTPs(selectionEvents(t, r, d, s)))
	require.Zero(t, r.HTTPRetentionStats().Used)
}

func TestHTTPRetentionExpiryAndConflictingOverlapReleaseOwnership(t *testing.T) {
	for _, scenario := range []string{"expiry", "overlap"} {
		t.Run(scenario, func(t *testing.T) {
			r, d, s := selectedHTTPRuntime(t, aggregateHTTPProfile(t, 128<<10))
			at := time.Unix(5900, 0)
			observe := func(payload string) {
				require.NoError(t, r.ObservePacket(Source{NodeID: "boundary"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 101, 0, "A", payload, at, 18080)))
			}
			observe("GET /pending")
			require.Positive(t, r.HTTPRetentionStats().Used)
			if scenario == "expiry" {
				r.Expire(at.Add(6 * time.Minute))
				require.Empty(t, r.activeTCPFlows)
				require.Zero(t, r.HTTPRetentionStats().Used)
			} else {
				observe("XET /pending")
				for _, stream := range r.activeTCPFlows {
					require.True(t, stream.integrityFailed)
					require.Nil(t, stream.marks)
				}
				require.Positive(t, r.HTTPRetentionStats().Used, "retired semantic buffer does not prematurely release live native descriptor/workspace")
			}
			require.Empty(t, selectedHTTPs(selectionEvents(t, r, d, s)))
			require.Zero(t, r.HTTPRetentionStats().Used)
			require.Equal(t, r.HTTPRetentionStats(), r.Stats().HTTPRetention)
		})
	}
}

func TestHTTPRetentionInvalidPageCountNeverReservesEvenUnlimitedUint64(t *testing.T) {
	b := &httpRetentionBudget{stats: HTTPRetentionStats{Limit: math.MaxUint64}}
	require.False(t, b.ReservePages(-1, nil))
	require.False(t, b.ReservePages(math.MaxInt, nil))
	require.Zero(t, b.snapshot().Used)
	require.EqualValues(t, 2, b.snapshot().PagesRejected)
}
