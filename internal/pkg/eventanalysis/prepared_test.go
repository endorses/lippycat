package eventanalysis

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/stretchr/testify/require"
)

func TestPreparedPacketProgressRefusalCannotAnchorRuntime(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	info := tcpPacket(t, 42000, 443, 100, true, nil, time.Time{})
	info.SourcePath = "prepared.pcapng"
	info.Provenance = &offline.PacketProvenance{EffectiveCapture: info.Packet.Metadata().CaptureInfo}
	info.ObservationScope = preparedScope(t, "edge", "session", "physical", info.SourcePath)
	source := Source{NodeID: "edge", InputFile: info.SourcePath}
	require.ErrorContains(t, r.ObservePreparedPacket(source, info), "known observation high-water")
	require.Zero(t, r.Stats().Observed)
	require.False(t, r.clocks[clockdomain.Replay].watermarkKnown)

	base := time.Date(0, 1, 1, 0, 0, 0, 7, time.UTC)
	info.ObservationTime, info.ObservationTimeKnown = base, true
	// An effective instant in the future cannot pre-age any bounded protocol
	// owner beyond explicitly supplied progress, even when both are exact.
	require.ErrorContains(t, r.ObservePreparedPacket(source, info), "timestamp differs")
	require.Zero(t, r.Stats().Observed)
	require.False(t, r.clocks[clockdomain.Replay].watermarkKnown)
	info.Packet.Metadata().Timestamp = base
	info.Provenance.EffectiveCapture.Timestamp = base
	require.NoError(t, r.ObservePreparedPacket(source, info))
	require.EqualValues(t, 1, r.Stats().Observed)
	require.True(t, r.clocks[clockdomain.Replay].watermarkKnown)
	require.True(t, base.Equal(r.clocks[clockdomain.Replay].watermark))
	require.False(t, r.clocks[clockdomain.Live].watermarkKnown)
}

func TestPreparedPacketRefusalDoesNotChangeNativeObservationAPI(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	base := time.Date(0, 1, 1, 0, 0, 0, 7, time.UTC)
	info := tcpPacket(t, 42000, 443, 100, true, nil, base)
	info.SourcePath = "native.pcapng"
	info.Provenance = &offline.PacketProvenance{EffectiveCapture: info.Packet.Metadata().CaptureInfo}
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, info))
	require.True(t, r.clocks[clockdomain.Replay].watermarkKnown)
	require.True(t, base.Equal(r.clocks[clockdomain.Replay].watermark))
}

func preparedScope(t *testing.T, node, session, epoch, path string) observationscope.Scope {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{NodeID: node, ProducerSessionID: session, CaptureEpoch: epoch, InputFile: path})
	require.NoError(t, err)
	return scope
}
func preparedOwnerPacket(t *testing.T, node, session, epoch, path string) capture.PacketInfo {
	t.Helper()
	at := time.Date(0, 1, 1, 0, 0, 0, 7, time.UTC)
	info := tcpPacket(t, 42000, 443, 100, true, nil, at)
	info.SourcePath = path
	info.Provenance = &offline.PacketProvenance{EffectiveCapture: info.Packet.Metadata().CaptureInfo}
	info.ObservationTime, info.ObservationTimeKnown = at, true
	info.ObservationScope = preparedScope(t, node, session, epoch, path)
	return info
}

func TestPreparedReplayOwnerAdmissionIsAtomic(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	first := preparedOwnerPacket(t, "node", "session", "physical", "first.pcap")
	other := preparedOwnerPacket(t, "node", "session", "other", "second.pcap")
	require.ErrorContains(t, r.PreparePackets([]capture.PacketInfo{first, other}), "unrelated replay owners")
	require.Equal(t, preparedReplayOwner{}, r.preparedReplayOwner)
	missing := preparedOwnerPacket(t, "node", "session", "", "unknown.pcap")
	require.ErrorContains(t, r.PreparePackets([]capture.PacketInfo{first, missing}), "known ingress")
	require.Equal(t, preparedReplayOwner{}, r.preparedReplayOwner)
	require.NoError(t, r.PreparePackets([]capture.PacketInfo{first}))
	require.Zero(t, r.Stats().Observed)
	require.False(t, r.clocks[clockdomain.Replay].watermarkKnown)
	same := preparedOwnerPacket(t, "node", "session", "physical", "second.pcap")
	require.NoError(t, r.ObservePreparedPacket(Source{}, same))
	for _, changed := range []capture.PacketInfo{other, preparedOwnerPacket(t, "foreign", "session", "physical", "first.pcap"), preparedOwnerPacket(t, "node", "foreign", "physical", "first.pcap")} {
		require.ErrorContains(t, r.ObservePreparedPacket(Source{}, changed), "unrelated replay owner")
	}
	require.EqualValues(t, 1, r.Stats().Observed)
	before := r.clocks[clockdomain.Replay]
	r.ReplayProgress(first.ObservationTime.Add(24 * time.Hour))
	r.EOFDomain(clockdomain.Replay)
	r.EOF()
	require.Equal(t, before, r.clocks[clockdomain.Replay])
	require.ErrorContains(t, r.Reset(), "requires runtime close")
	require.ErrorContains(t, r.ObservePacket(Source{}, first), "native replay")
	ancillary := tcpPacket(t, 42001, 443, 100, true, nil, first.ObservationTime)
	capture.StampObservationScope(ancillary.Packet, first.ObservationScope)
	require.ErrorContains(t, r.ObservePacket(Source{}, ancillary), "native replay")

	require.ErrorContains(t, r.ObserveEnvelopes(Source{}, []*pipeline.PacketEnvelope{{Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay}}}), "native replay")
	require.NoError(t, r.ObservePacket(Source{}, tcpPacket(t, 43000, 443, 100, true, nil, time.Now())))
	require.EqualValues(t, 2, r.Stats().Observed)
}

func TestPreparedReplayRefusesPreviouslyNativeTimeline(t *testing.T) {
	for _, progressOnly := range []bool{false, true} {
		r, _, _ := testRuntime(t, 16)
		t.Cleanup(r.Close)
		info := preparedOwnerPacket(t, "node", "session", "physical", "file.pcap")
		if progressOnly {
			r.ReplayProgress(info.ObservationTime)
		} else {
			require.NoError(t, r.ObservePacket(Source{}, info))
		}
		require.ErrorContains(t, r.PreparePackets([]capture.PacketInfo{info}), "native replay timeline")
		require.ErrorContains(t, r.ObservePreparedPacket(Source{}, info), "native replay timeline")
	}
}

func TestPreparedReplayConcurrentOwnerAdmission(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	infos := []capture.PacketInfo{preparedOwnerPacket(t, "node", "session", "one", "file.pcap"), preparedOwnerPacket(t, "node", "session", "two", "file.pcap")}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, info := range infos {
		wg.Add(1)
		go func(info capture.PacketInfo) { defer wg.Done(); results <- r.ObservePreparedPacket(Source{}, info) }(info)
	}
	wg.Wait()
	close(results)
	accepted := 0
	for err := range results {
		if err == nil {
			accepted++
		} else {
			require.ErrorContains(t, err, "unrelated replay owner")
		}
	}
	require.Equal(t, 1, accepted)
	require.EqualValues(t, 1, r.Stats().Observed)
}

func TestFinishPreparedCaptureFinalizesOnlyJoinedReplay(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	t.Cleanup(r.Close)
	at := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
	scope := preparedScope(t, "edge", "session", "physical", "first.pcapng")
	observe := func(sequence uint32, syn bool, payload []byte, when time.Time) {
		info := tcpPacket(t, 80, 42000, sequence, syn, payload, when)
		info.SourcePath = "first.pcapng"
		info.ObservationScope = scope
		info.Provenance = &offline.PacketProvenance{EffectiveCapture: info.Packet.Metadata().CaptureInfo}
		info.ObservationTime, info.ObservationTimeKnown = when, true
		require.NoError(t, r.ObservePreparedPacket(Source{NodeID: "edge"}, info))
	}
	observe(100, true, nil, at)
	payload := []byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc")
	observe(101, false, payload, at.Add(time.Second))
	liveAt := at.Add(24 * time.Hour)
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, tcpPacket(t, 80, 42000, 100, true, nil, liveAt)))
	require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, tcpPacket(t, 80, 42000, 101, false, payload, liveAt.Add(time.Second))))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Replay))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Live))
	beforeLive := r.runtimeClock
	beforeBudget := r.ReassemblyRetentionStats().Used
	require.ErrorContains(t, r.FinishPreparedCapture(preparedScope(t, "edge", "session", "future", "other.pcapng")), "unrelated replay owner")
	require.Equal(t, 2, r.connections.Stats().Depth)
	require.NoError(t, r.FinishPreparedCapture(scope))
	require.Zero(t, domainStreamCount(r, clockdomain.Replay))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Live))
	require.Equal(t, 1, r.connections.Stats().Depth)
	require.Equal(t, beforeLive, r.runtimeClock)
	require.Less(t, r.ReassemblyRetentionStats().Used, beforeBudget)
	require.Positive(t, r.ReassemblyRetentionStats().Used, "live stream retains its shared-budget reservation")
	require.False(t, r.clocks[clockdomain.Replay].watermarkKnown)
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	count, httpCount := 0, 0
	for _, event := range sink.events {
		switch ev := event.(type) {
		case events.ConnEvent:
			count++
			require.True(t, ev.Envelope().Timestamp.Equal(at))
			require.Equal(t, time.Second, ev.Duration)
		case events.HTTPEvent:
			httpCount++
			require.True(t, ev.Envelope().Timestamp.Equal(at.Add(time.Second)))
			require.True(t, ev.Envelope().Partial)
		}
	}
	observed := len(sink.events)
	sink.mu.Unlock()
	require.Equal(t, 1, count)
	require.Zero(t, httpCount, "EOF must not invent a complete fixed-length HTTP body from an accepted partial TCP prefix")
	require.NoError(t, r.FinishPreparedCapture(scope))
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	require.Len(t, sink.events, observed)
	sink.mu.Unlock()
	info := preparedOwnerPacket(t, "edge", "session", "physical", "another.pcapng")
	require.ErrorContains(t, r.PreparePackets([]capture.PacketInfo{info}), "finished")
	require.ErrorContains(t, r.ObservePreparedPacket(Source{}, info), "finished")
	require.ErrorContains(t, r.FinishPreparedCapture(preparedScope(t, "other", "session", "physical", "first.pcapng")), "unrelated replay owner")
	r.Close()
	require.Empty(t, r.activeTCPFlows)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, r.FinishPreparedCapture(scope))
}

func TestFinishPreparedCaptureUnboundLeavesNativeReplayUntouched(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	info := preparedOwnerPacket(t, "edge", "session", "physical", "native.pcapng")
	require.NoError(t, r.ObservePacket(Source{}, info))
	before := r.clocks[clockdomain.Replay]
	require.NoError(t, r.FinishPreparedCapture(info.ObservationScope))
	require.Equal(t, 1, domainStreamCount(r, clockdomain.Replay))
	require.Equal(t, before, r.clocks[clockdomain.Replay])
	require.Equal(t, 1, r.connections.Stats().Depth)
	require.False(t, r.preparedReplayFinished)
}

func TestCheckPreparedPacketsDoesNotBindOrMutateRuntime(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	first := preparedOwnerPacket(t, "edge", "session", "first", "first.pcapng")
	second := preparedOwnerPacket(t, "edge", "session", "second", "second.pcapng")
	stats := r.Stats()
	clocks, activeClock := r.clocks, r.runtimeClock
	generations := r.domainGeneration
	for _, info := range []capture.PacketInfo{first, second} {
		require.NoError(t, r.CheckPreparedPackets([]capture.PacketInfo{info}))
	}
	require.Equal(t, preparedReplayOwner{}, r.preparedReplayOwner)
	require.False(t, r.nativeReplaySeen)
	require.False(t, r.preparedReplayFinished)
	require.Equal(t, stats, r.Stats())
	require.Equal(t, clocks, r.clocks)
	require.Equal(t, activeClock, r.runtimeClock)
	require.Equal(t, generations, r.domainGeneration)
	require.ErrorContains(t, r.CheckPreparedPackets([]capture.PacketInfo{first, second}), "unrelated replay owners")
	malformed := first
	malformed.ObservationTimeKnown = false
	require.ErrorContains(t, r.CheckPreparedPackets([]capture.PacketInfo{first, malformed}), "known observation high-water")
	require.Equal(t, preparedReplayOwner{}, r.preparedReplayOwner)
	// Checking first did not reserve it; another valid owner may win admission.
	require.NoError(t, r.PreparePackets([]capture.PacketInfo{second}))
	require.NoError(t, r.CheckPreparedPackets([]capture.PacketInfo{second}))
	checkErr := r.CheckPreparedPackets([]capture.PacketInfo{first})
	require.ErrorContains(t, checkErr, "unrelated replay owner")
	require.EqualError(t, r.PreparePackets([]capture.PacketInfo{first}), checkErr.Error())
	require.Equal(t, stats, r.Stats())
	require.Equal(t, clocks, r.clocks)
	require.NoError(t, r.FinishPreparedCapture(second.ObservationScope))
	before := r.domainGeneration
	require.ErrorContains(t, r.CheckPreparedPackets([]capture.PacketInfo{second}), "finished")
	require.Equal(t, before, r.domainGeneration)
	require.ErrorContains(t, r.PreparePackets([]capture.PacketInfo{second}), "finished")
	r.Close()
	require.ErrorContains(t, r.CheckPreparedPackets([]capture.PacketInfo{second}), "closed")
}

func TestCheckPreparedPacketsRefusesNativeTimelineWithoutChangingIt(t *testing.T) {
	r, _, _ := testRuntime(t, 16)
	t.Cleanup(r.Close)
	info := preparedOwnerPacket(t, "edge", "session", "physical", "native.pcapng")
	require.NoError(t, r.ObservePacket(Source{}, info))
	clocks, activeClock, stats := r.clocks, r.runtimeClock, r.Stats()
	require.ErrorContains(t, r.CheckPreparedPackets([]capture.PacketInfo{info}), "native replay timeline")
	require.Equal(t, clocks, r.clocks)
	require.Equal(t, activeClock, r.runtimeClock)
	require.Equal(t, stats, r.Stats())
	require.Equal(t, preparedReplayOwner{}, r.preparedReplayOwner)
}
