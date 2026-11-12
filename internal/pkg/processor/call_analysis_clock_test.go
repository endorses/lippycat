//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sms"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

func clockCallPacket(id, method, cseqMethod string, code uint32, at time.Time) *data.CapturedPacket {
	return &data.CapturedPacket{TimestampNs: at.UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: id, Method: method, CseqMethod: cseqMethod, ResponseCode: code, CseqNumber: 1, ViaBranch: "one", FromTag: "from-" + id, ToTag: "to-" + id, FromUser: "12025550101", ToUser: "12025550102"}}}
}

func TestCompletionMonitorReplayGraceAndRetryIgnoreWallProgress(t *testing.T) {
	wall, at := time.Unix(100000, 0), time.Unix(100, 0)
	a := voip.NewCallAggregator()
	registry := NewCallLifecycleRegistry(CallLifecycleConfig{})
	monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{Now: func() time.Time { return wall }, GracePeriod: time.Second, RetryWindow: time.Minute}, a, nil, registry)
	a.AdvanceCaptureAnalysis("pass", at)
	for _, tc := range []struct{ id, scope string }{{"replay", "pass"}, {"live", ""}} {
		require.True(t, monitor.ProcessPacketScopedAnalysis(clockCallPacket(tc.id, "INVITE", "INVITE", 0, at), "source", tc.scope))
		require.True(t, monitor.ProcessPacketScopedAnalysis(clockCallPacket(tc.id, "RESPONSE", "INVITE", 503, at), "source", tc.scope))
	}
	wall = wall.Add(24 * time.Hour)
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.True(t, registry.IsFinalized("live"))
	require.False(t, registry.IsFinalized("replay"))
	a.AdvanceCaptureAnalysis("pass", at.Add(time.Minute-time.Nanosecond))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.False(t, registry.IsFinalized("replay"))
	a.AdvanceCaptureAnalysis("pass", at.Add(time.Minute))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.True(t, registry.IsFinalized("replay"))

	a.AdvanceCaptureAnalysis("grace", at)
	require.True(t, monitor.ProcessPacketScopedAnalysis(clockCallPacket("bye", "INVITE", "INVITE", 0, at), "source", "grace"))
	require.True(t, monitor.ProcessPacketScopedAnalysis(clockCallPacket("bye", "BYE", "BYE", 0, at.Add(-time.Hour)), "source", "grace"))
	wall = wall.Add(24 * time.Hour)
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.False(t, registry.IsFinalized("bye"))
	a.AdvanceCaptureAnalysis("grace", at.Add(voip.DefaultBYETimewait))
	monitor.checkEndedCalls()
	// Native completion reports that no RTP is expected; its grace uses the
	// same capture clock and expires inclusively, without moving display time.
	monitor.mu.Lock()
	monitor.pendingClose["bye"].rtpExpected = false
	monitor.mu.Unlock()
	a.AdvanceCaptureAnalysis("grace", at.Add(voip.DefaultBYETimewait+time.Second-time.Nanosecond))
	monitor.processPendingClose()
	require.False(t, registry.IsFinalized("bye"))
	a.AdvanceCaptureAnalysis("grace", at.Add(voip.DefaultBYETimewait+time.Second))
	monitor.processPendingClose()
	require.True(t, registry.IsFinalized("bye"))
}

func TestCorrelatorReplayClockExpiryAndPhoneWindow(t *testing.T) {
	cc := NewCallCorrelator()
	defer cc.Stop()
	wall, at := time.Unix(100000, 0), time.Unix(100, 0)
	cc.now = func() time.Time { return wall }
	cc.AdvanceCaptureAnalysis("pass", at)
	cc.processPacketScoped(clockCallPacket("replay", "INVITE", "INVITE", 0, at), "source", "pass")
	cc.processPacketScoped(clockCallPacket("live", "INVITE", "INVITE", 0, at), "source", "")
	wall = wall.Add(24 * time.Hour)
	cc.cleanupStaleCalls(20 * time.Minute)
	require.Len(t, cc.GetCorrelatedCalls(), 1, "paused replay survives live cleanup")
	// A later effective observation is outside the phone inference window even
	// when the next leg's original timestamp runs backward.
	cc.AdvanceCaptureAnalysis("pass", at.Add(31*time.Second))
	cc.processPacketScoped(clockCallPacket("different-tags", "INVITE", "INVITE", 0, at.Add(-time.Hour)), "source", "pass")
	require.Len(t, cc.GetCorrelatedCalls(), 2)
	cc.AdvanceCaptureAnalysis("pass", at.Add(20*time.Minute))
	require.Len(t, cc.GetCorrelatedCalls(), 1, "first call expires at its exact capture deadline")
	cc.AdvanceCaptureAnalysis("pass", at.Add(-time.Hour))
	require.Len(t, cc.GetCorrelatedCalls(), 1)
	cc.FinishCaptureAnalysis("pass")
	require.NotContains(t, cc.analysisClocks, "pass")
	require.Empty(t, cc.callsByPhonePair)
	wall = wall.Add(20 * time.Minute)
	cc.cleanupStaleCalls(20 * time.Minute)
	require.Empty(t, cc.GetCorrelatedCalls(), "retired display snapshots keep the existing run-clock retention")
}

func TestCallAnalysisObservationHooksKeepConsumerOrderAndExpireSMS(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "analysis-clock"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	at := time.Unix(100, 0)
	first := replayCallBatch(t, local.SourceID(), "one", "sms", true, at)
	first.Envelopes[0].Source.ObservationTime, first.Envelopes[0].Source.ObservationTimeKnown = at, true
	scope := p.rawCallScope(first)
	p.advanceCallAnalysisObservation(first, 0)
	p.advanceCallCorrelationObservation(first, 0)
	packet := scopedCallPacket(clockCallPacket("sms", "MESSAGE", "MESSAGE", 0, at), scope)
	packet.Metadata.Sip.Sms = grpcadapter.ToProtoSMS(&sms.Message{Status: sms.StatusDecoded, Encoding: sms.EncodingGSM7, Direction: sms.DirectionMO, To: "+123", Text: "first", Concat: &sms.Concatenation{Reference: 42, ReferenceBits: 8, Total: 2, Part: 1}})
	p.callAggregator.ProcessPacketScopedAnalysis(packet, local.SourceID(), scope)
	stored, ok := p.callAggregator.GetCall(packet.Metadata.Sip.CallId)
	require.True(t, ok)
	require.Equal(t, sms.AssemblyPending, stored.SMS[0].Message.Assembly.Status)

	progress := replayCallBatch(t, local.SourceID(), "one", "unrelated", true, at.Add(-time.Hour))
	progress.Envelopes[0].Metadata = nil // The progress hook runs before this shortcut.
	progress.Envelopes[0].Source.ObservationTime = at.Add(5 * time.Minute)
	progress.Envelopes[0].Source.ObservationTimeKnown = true
	p.advanceCallAnalysisObservation(progress, 0)
	stored, _ = p.callAggregator.GetCall(packet.Metadata.Sip.CallId)
	require.Equal(t, sms.AssemblyExpired, stored.SMS[0].Message.Assembly.Status)
	require.Equal(t, at, stored.StartTime, "the private clock does not restamp display history")
	require.Equal(t, at, p.callCorrelator.analysisClocks[scope].Now(), "aggregation cannot age the later correlation consumer")
	p.advanceCallCorrelationObservation(progress, 0)
	require.Equal(t, at.Add(5*time.Minute), p.callCorrelator.analysisClocks[scope].Now())
	progress.Envelopes[0].Source.ObservationTime = at.Add(24 * time.Hour)
	progress.Envelopes[0].Source.ObservationTimeKnown = false
	p.advanceCallAnalysisObservation(progress, 0)
	require.Equal(t, at.Add(5*time.Minute), p.callAggregator.DecisionTime(packet.Metadata.Sip.CallId))
	p.retireCallAnalysisScope(scope)
	require.NotContains(t, p.callCorrelator.analysisClocks, scope)
}

func TestCallClockActualBatchPipelineExpiresSMSBeforeBackwardPart(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "analysis-pipeline"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	p.subscriberManager.Add("clock-pipeline")
	at := time.Unix(100, 0)
	part := func(id string, number uint8, physical time.Time) *data.CapturedPacket {
		packet := clockCallPacket(id, "MESSAGE", "MESSAGE", 0, physical)
		packet.Metadata.Sip.Sms = grpcadapter.ToProtoSMS(&sms.Message{Status: sms.StatusDecoded, Encoding: sms.EncodingGSM7, Direction: sms.DirectionMO, To: "+123", Text: id, Concat: &sms.Concatenation{Reference: 42, ReferenceBits: 8, Total: 2, Part: number}})
		return packet
	}
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: "ordered", Packets: []*data.CapturedPacket{
		part("first", 1, at),
		{TimestampNs: at.Add(5 * time.Minute).UnixNano(), Metadata: &data.PacketMetadata{Transport: "udp"}},
		part("last", 2, at.Add(-time.Hour)),
	}})
	require.NoError(t, err)
	batch.HistoricalReplay = true
	for i, envelope := range batch.Envelopes {
		envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = at, true
		if i > 0 {
			envelope.Source.ObservationTime = at.Add(5 * time.Minute)
		}
	}
	p.processBatch(batch)
	scope := p.rawCallScope(batch)
	first, ok := p.callAggregator.GetCall(scopedCallKey(scope, "first"))
	require.True(t, ok)
	require.Equal(t, sms.AssemblyExpired, first.SMS[0].Message.Assembly.Status)
	last, ok := p.callAggregator.GetCall(scopedCallKey(scope, "last"))
	require.True(t, ok)
	require.Equal(t, sms.AssemblyPending, last.SMS[0].Message.Assembly.Status)
	require.Equal(t, at.Add(-time.Hour), last.StartTime)
}

func TestCallClockActualBatchCorrelationDoesNotBorrowFutureStageTime(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "correlation-pipeline"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	p.subscriberManager.Add("clock-pipeline")
	at := time.Unix(100, 0)
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: "ordered", Packets: []*data.CapturedPacket{
		clockCallPacket("first", "INVITE", "INVITE", 0, at),
		clockCallPacket("second", "INVITE", "INVITE", 0, at.Add(31*time.Second)),
		{TimestampNs: at.Add(20 * time.Minute).UnixNano(), Metadata: &data.PacketMetadata{Transport: "udp"}},
	}})
	require.NoError(t, err)
	batch.HistoricalReplay = true
	for i, observed := range []time.Time{at, at.Add(31 * time.Second), at.Add(20 * time.Minute)} {
		batch.Envelopes[i].Source.ObservationTime, batch.Envelopes[i].Source.ObservationTimeKnown = observed, true
	}
	p.processBatch(batch)
	calls := p.callCorrelator.GetCorrelatedCalls()
	require.Len(t, calls, 1)
	require.Len(t, calls[0].CallLegs, 1)
	require.Contains(t, calls[0].CallLegs, "second", "the first call expired without merging the second leg")
}

func TestCallClockNoOutputShortcutStillAdvancesAcceptedObservation(t *testing.T) {
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "no-output-clock"})
	require.NoError(t, err)
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	require.False(t, p.needsPacketOutput())
	require.False(t, p.wantsEventAnalysis())
	at := time.Unix(100, 0)
	batch := replayCallBatch(t, local.SourceID(), "no-output", "unrelated", true, at)
	scope := p.rawCallScope(batch)
	key := scopedCallKey(scope, "ending")
	p.callAggregator.AdvanceCaptureAnalysis(scope, at)
	p.callAggregator.ProcessPacketScopedAnalysis(clockCallPacket(key, "BYE", "BYE", 0, at), local.SourceID(), scope)
	batch.Envelopes[0].Metadata = nil
	batch.Envelopes[0].Source.ObservationTime, batch.Envelopes[0].Source.ObservationTimeKnown = at.Add(time.Hour), true
	p.processBatch(batch)
	require.Equal(t, at.Add(time.Hour), p.callAggregator.DecisionTime(key))
	require.Equal(t, at.Add(time.Hour), p.callCorrelator.analysisClocks[scope].Now())
}
