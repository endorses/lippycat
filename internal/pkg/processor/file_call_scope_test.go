//go:build processor || tap || all

package processor

import (
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func fileCallFacts() observationscope.Facts {
	return observationscope.Facts{NodeID: "edge", ProducerSessionID: "producer", CaptureEpoch: "physical", InputFile: "input.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true, ObservationDomainKnown: true}
}
func testFileCallScope(t *testing.T, parent string, facts observationscope.Facts) string {
	t.Helper()
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	child, err := fileCallScope(parent, scope)
	require.NoError(t, err)
	return child
}

func TestFileCallScopeClosedCodecAndFamilies(t *testing.T) {
	facts := fileCallFacts()
	first := testFileCallScope(t, "replay/one", facts)
	require.True(t, validCallScope(first))
	require.Equal(t, "replay/one", callScopeOwner(first))
	require.True(t, callScopeBelongsTo(first, "replay/one"))
	require.True(t, callScopeBelongsTo(first, first))
	require.False(t, callScopeBelongsTo(first, "replay/on"))
	require.False(t, callScopeBelongsTo("replay/one/filefake", "replay/one"))
	require.False(t, callScopeBelongsTo(testFileCallScope(t, "replay/one/filefake", facts), "replay/one"))
	require.False(t, callScopeBelongsTo("live", "replay/one"))
	for _, change := range []func(*observationscope.Facts){
		func(f *observationscope.Facts) { f.NodeID = "other" }, func(f *observationscope.Facts) { f.ProducerSessionID = "other" }, func(f *observationscope.Facts) { f.CaptureEpoch = "other" }, func(f *observationscope.Facts) { f.InputFile = "other" },
		func(f *observationscope.Facts) { f.FileArgumentIndex = 1 }, func(f *observationscope.Facts) { f.FileArgumentIndexKnown = false }, func(f *observationscope.Facts) { f.FileSectionID = 1 }, func(f *observationscope.Facts) { f.FileSectionIDKnown = false }, func(f *observationscope.Facts) { f.FileInterfaceID = 1 }, func(f *observationscope.Facts) { f.FileInterfaceIDKnown = false }, func(f *observationscope.Facts) { f.ObservationDomain = 1 }, func(f *observationscope.Facts) { f.ObservationDomainKnown = false },
	} {
		changed := facts
		change(&changed)
		second := testFileCallScope(t, "replay/one", changed)
		require.NotEqual(t, first, second)
		require.True(t, callScopeBelongsTo(second, "replay/one"))
		require.False(t, callScopeBelongsTo(second, first), "exact child finalization must not select its siblings")
	}
	projected := facts
	projected.IPVersion = 6
	projected.EncapsulationKnown = true
	projected.InterfaceName = "display-only"
	projected.InterfaceIndex = 17
	projected.InterfaceIndexKnown = true
	require.Equal(t, first, testFileCallScope(t, "replay/one", projected))
	scope, err := observationscope.New(facts)
	require.NoError(t, err)
	_, err = fileCallScope(first, scope)
	require.Error(t, err, "children cannot become parents")
	_, err = fileCallScope("live", scope)
	require.Error(t, err)
	for _, bad := range []string{fileCallScopePrefix, first + "=", first + ".extra", fileCallScopePrefix + base64.RawURLEncoding.EncodeToString([]byte("live")) + "." + strings.Split(strings.TrimPrefix(first, fileCallScopePrefix), ".")[1]} {
		require.False(t, validCallScope(bad), bad)
		require.Empty(t, callScopeOwner(bad))
		require.False(t, callScopeBelongsTo(bad, "replay/one"))
	}
	encodedParent, encodedKey, _ := strings.Cut(strings.TrimPrefix(first, fileCallScopePrefix), ".")
	rawKey, err := base64.RawURLEncoding.Strict().DecodeString(encodedKey)
	require.NoError(t, err)
	for _, mutate := range []func([]byte){func(b []byte) { b[len(b)-20] = 2 }, func(b []byte) { b[len(b)-20] = 0; b[len(b)-16] = 1 }, func(b []byte) { b[0] = '!' }} {
		changed := append([]byte(nil), rawKey...)
		mutate(changed)
		bad := fileCallScopePrefix + encodedParent + "." + base64.RawURLEncoding.EncodeToString(changed)
		require.False(t, validCallScope(bad))
		require.False(t, callScopeBelongsTo(bad, "replay/one"))
	}
	key := scopedCallKey(first, "same-call")
	got, original, ok := splitScopedCallKey(key)
	require.True(t, ok)
	require.Equal(t, first, got)
	require.Equal(t, "same-call", original)
}

func TestFileCallScopeFamilyJoinsDetachedWriterCallback(t *testing.T) {
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir = true, t.TempDir()
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var unblock sync.Once
	cfg.OnFileClose = func(string) {
		select {
		case <-entered:
		default:
			close(entered)
			<-release
		}
	}
	writer, err := NewPcapWriterManager(cfg)
	require.NoError(t, err)
	monitor := NewCallCompletionMonitorWithLifecycle(DefaultCallCompletionMonitorConfig(), voip.NewCallAggregator(), writer, writer.lifecycle)
	session := newSessionOutputManager(writer, monitor)
	require.NoError(t, session.SetCallIDDisplay(displayScopedCallID))
	first := testFileCallScope(t, "replay/one", fileCallFacts())
	facts := fileCallFacts()
	facts.FileArgumentIndex = 1
	second := testFileCallScope(t, "replay/one", facts)
	keys := []string{scopedCallKey(first, "same"), scopedCallKey(second, "same"), scopedCallKey("live", "same")}
	for _, key := range keys {
		require.NoError(t, session.WritePacket(key, "a", "b", time.Unix(100, 0), []byte{1, 2}, layers.LinkTypeEthernet, false))
	}
	var finalErr error
	go func() { defer close(done); _, finalErr = writer.FinalizeCall(keys[0], CallFinalizationManual) }()
	t.Cleanup(func() { unblock.Do(func() { close(release) }); <-done; require.NoError(t, session.Close()) })
	<-entered
	require.ErrorIs(t, session.FinishCaptureScope(first), ErrCaptureScopeUnsettled)
	writer.mu.RLock()
	_, secondOpen := writer.writers[keys[1]]
	writer.mu.RUnlock()
	require.True(t, secondOpen)
	require.ErrorIs(t, session.FinishCaptureScope("replay/one"), ErrCaptureScopeUnsettled)
	writer.mu.RLock()
	_, liveOpen := writer.writers[keys[2]]
	_, secondOpen = writer.writers[keys[1]]
	writer.mu.RUnlock()
	require.True(t, liveOpen)
	require.False(t, secondOpen)
	unblock.Do(func() { close(release) })
	<-done
	require.NoError(t, finalErr)
	require.NoError(t, session.FinishCaptureScope("replay/one"))
	require.NoError(t, session.WritePacket(keys[2], "a", "b", time.Unix(101, 0), []byte{3}, layers.LinkTypeEthernet, false))
}

func TestMonitorFileAnalysisRejectsOwnerBeforeLifecycleRestart(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{})
	monitor := NewCallCompletionMonitorWithLifecycle(DefaultCallCompletionMonitorConfig(), aggregator, nil, lifecycle)
	parent := "replay/one"
	child := testFileCallScope(t, parent, fileCallFacts())
	key := scopedCallKey(child, "same")
	packet := func(number uint64, tag string) *data.CapturedPacket {
		return &data.CapturedPacket{TimestampNs: time.Unix(100, 0).UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: key, Method: "INVITE", CseqMethod: "INVITE", CseqNumber: number, ViaBranch: "z9hG4bK-" + tag, FromTag: tag}}}
	}
	require.False(t, monitor.ProcessPacketAnalysis(packet(1, "old"), "hunter", child, parent))
	require.Zero(t, aggregator.GetCallCount())
	require.Zero(t, lifecycle.Telemetry().ActiveCalls)
	require.True(t, aggregator.BeginCaptureAnalysis(parent))
	require.True(t, monitor.ProcessPacketAnalysis(packet(1, "old"), "hunter", child, parent))
	require.True(t, lifecycle.Finalize(key, CallFinalizationManual).Finalized)
	before, _ := aggregator.GetCall(key)
	require.True(t, aggregator.CanRestartInvite(packet(2, "new").Metadata.Sip), "fixture must otherwise qualify to restart")
	require.False(t, monitor.ProcessPacketAnalysis(packet(2, "new"), "hunter", child, "replay/missing"))
	after, _ := aggregator.GetCall(key)
	require.Equal(t, before.AttemptVersion, after.AttemptVersion)
	require.True(t, lifecycle.IsFinalized(key))
	require.Zero(t, lifecycle.Telemetry().ActiveCalls)
	require.True(t, monitor.ProcessPacketAnalysis(packet(2, "new"), "hunter", child, parent))
	require.False(t, lifecycle.IsFinalized(key))
	aggregator.FinishCaptureAnalysis(parent)
	require.False(t, monitor.ProcessPacketAnalysis(packet(3, "later"), "hunter", child, parent))
}
