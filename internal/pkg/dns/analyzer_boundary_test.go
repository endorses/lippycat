package dns

import (
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func analyzerBoundaryPacket(name string, at time.Time) gopacket.Packet {
	packet := createDNSQueryPacket("abcdefghijklmnopqrstuvwxyz0123456789." + name)
	packet.Metadata().Timestamp = at
	return packet
}

func TestAnalyzerCaptureBoundaryRetiresEvidenceAndFencesQueuedPackets(t *testing.T) {
	analyzer := NewAnalyzer(true)
	t.Cleanup(analyzer.Stop)
	boundary := time.Now()
	original := analyzerBoundaryPacket("before.example.test", boundary.Add(-time.Millisecond))
	require.NotNil(t, analyzer.ProcessPacket(original))
	reports := analyzer.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 1, reports[0].QueryCount)
	retired := analyzer.tunneling
	config := retired.config
	analyzer.AdvanceBoundary(boundary)
	require.True(t, retired.Stats().Stopped)
	require.NotSame(t, retired, analyzer.tunneling)
	require.Equal(t, config, analyzer.tunneling.config, "source replacement preserves existing resolved detector defaults")
	for _, at := range []time.Time{boundary.Add(-time.Millisecond), boundary, {}} {
		metadata := analyzer.ProcessPacket(analyzerBoundaryPacket("queued.example.test", at))
		require.NotNil(t, metadata, "old originals may still expose stateless parsed DNS metadata")
		require.Equal(t, "abcdefghijklmnopqrstuvwxyz0123456789.queued.example.test", metadata.QueryName)
		require.Zero(t, metadata.TunnelingScore)
	}
	require.Empty(t, analyzer.GetSuspiciousDomains(0, 10), "queued old packets cannot seed post-gap evidence")
	require.NotNil(t, analyzer.ProcessPacket(analyzerBoundaryPacket("after.example.test", boundary.Add(time.Millisecond))))
	reports = analyzer.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 1, reports[0].QueryCount)
	current := analyzer.tunneling
	analyzer.AdvanceBoundary(boundary)
	analyzer.AdvanceBoundary(boundary.Add(-time.Second))
	analyzer.AdvanceBoundary(time.Time{})
	require.Same(t, current, analyzer.tunneling, "equal/backward/absent boundaries must not reset evidence")
	require.NotNil(t, analyzer.ProcessPacket(analyzerBoundaryPacket("later.example.test", boundary.Add(2*time.Millisecond))))
	require.EqualValues(t, 2, analyzer.GetSuspiciousDomains(0, 10)[0].QueryCount)
	analyzer.AdvanceBoundary(boundary.Add(time.Second))
	require.True(t, current.Stats().Stopped)
	require.Empty(t, analyzer.GetSuspiciousDomains(0, 10))
}

func TestAnalyzerCaptureBoundaryWithoutDetectorAndAfterStop(t *testing.T) {
	at := time.Now()
	for _, enabled := range []bool{false, true} {
		analyzer := NewAnalyzer(enabled)
		analyzer.AdvanceBoundary(at)
		require.Equal(t, enabled, analyzer.tunneling != nil)
		analyzer.Stop()
		analyzer.Stop()
		detector := analyzer.tunneling
		analyzer.AdvanceBoundary(at.Add(time.Second))
		require.Same(t, detector, analyzer.tunneling, "late boundary must not restart a stopped analyzer")
		require.NotNil(t, analyzer.ProcessPacket(analyzerBoundaryPacket("stopped.example.test", at.Add(2*time.Second))))
		require.Empty(t, analyzer.GetSuspiciousDomains(0, 10))
		if detector != nil {
			require.True(t, detector.Stats().Stopped)
		}
	}
}

func TestAnalyzerConcurrentBoundaryObservationAndStop(t *testing.T) {
	analyzer := NewAnalyzer(true)
	t.Cleanup(analyzer.Stop)
	at := time.Now()
	var workers sync.WaitGroup
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range 50 {
				analyzer.ProcessPacket(analyzerBoundaryPacket("concurrent.example.test", at.Add(time.Duration(i)*time.Millisecond)))
				analyzer.GetSuspiciousDomains(0, 1)
			}
		}()
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for i := range 10 {
			analyzer.AdvanceBoundary(at.Add(time.Duration(i) * time.Millisecond))
		}
		analyzer.Stop()
	}()
	workers.Wait()
	require.True(t, analyzer.stopped)
	require.True(t, analyzer.tunneling.Stats().Stopped)
}

func TestAnalyzerGenerationalReopenFencesQueuedPreRollbackOriginals(t *testing.T) {
	a := NewAnalyzer(true)
	t.Cleanup(a.Stop)
	message := evidenceMessage(t)
	first := clockdomain.CaptureBoundary{Generation: 1, At: time.Unix(90, 0), Epoch: message.ObservationScope.CaptureEpoch()}
	a.AdvanceCaptureBoundary(first)
	a.AnalyzeMessage(message)
	require.Len(t, a.GetSuspiciousDomains(0, 10), 1)
	second := clockdomain.CaptureBoundary{Generation: 2, At: first.At.Add(-time.Minute), RequireEpoch: true}
	a.AdvanceCaptureBoundary(second)
	require.Empty(t, a.GetSuspiciousDomains(0, 10))
	a.AnalyzeMessage(message)
	a.AnalyzeMetadata(message.Metadata, message.CaptureInfo.Timestamp, true)
	require.Empty(t, a.GetSuspiciousDomains(0, 10), "late pre-rollback and ambiguous originals cannot seed evidence")
	facts := message.ObservationScope.Facts()
	facts.CaptureEpoch = "replacement"
	message.ObservationScope = evidenceScope(t, facts)
	message.CaptureInfo.Timestamp = second.At.Add(time.Second)
	second.Epoch = facts.CaptureEpoch
	a.AdvanceCaptureBoundary(second)
	a.AnalyzeMessage(message)
	a.AdvanceCaptureBoundary(first)
	a.AdvanceCaptureBoundary(second)
	a.AnalyzeMessage(message)
	reports := a.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 2, reports[0].QueryCount)
}
