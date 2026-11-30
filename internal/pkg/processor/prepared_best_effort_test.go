//go:build processor || tap || all

package processor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

func bestEffortCaptureTestProcessor(t *testing.T, capacity int, perCallPCAP bool) *Processor {
	t.Helper()
	p := &Processor{callAggregator: voip.NewCallAggregatorWithCapacity(capacity), callCorrelator: NewCallCorrelator()}
	p.packetWork = newPacketWorkCounters(&p.packetsReceived, &p.packetsForwarded)
	config := DefaultPcapWriterConfig()
	config.Enabled, config.OutputDir, config.FilePattern = perCallPCAP, t.TempDir(), "{callid}.pcap"
	outputs, err := NewSessionOutputManager(config, nil, p.callAggregator)
	require.NoError(t, err)
	p.sessionOutputManager, p.callLifecycle = outputs, outputs.lifecycle
	t.Cleanup(func() { require.NoError(t, outputs.Close()) })
	return p
}

func bestEffortPreparedBatch(t *testing.T, transport packetwire.BestEffortReplayIdentity, packets ...*data.CapturedPacket) *source.PacketBatch {
	t.Helper()
	batch, err := source.FromProtoBatchWithOfflineProvenanceE(&data.PacketBatch{
		HunterId: "edge.example.test", ProducerSessionId: transport.ProducerSessionID, CaptureEpoch: transport.CaptureEpoch, Sequence: 1, Packets: packets,
	})
	require.NoError(t, err)
	return batch
}

func TestBestEffortPreparedCaptureBoundsAndJoinsIndependentFileOwners(t *testing.T) {
	p := bestEffortCaptureTestProcessor(t, 2, true)
	require.NoError(t, p.prepareBestEffortCallScopes())
	require.NoError(t, p.prepareBestEffortCallScopes())
	firstID := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "first"}
	secondID := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "second"}
	thirdID := packetwire.BestEffortReplayIdentity{ProducerSessionID: "another-run", CaptureEpoch: "first"}
	packet := preparedCallPacket(t, "same", 0, 0, 0)
	firstBatch := bestEffortPreparedBatch(t, firstID, packet)
	first, err := p.beginPreparedCallCaptureForBestEffort(firstBatch, firstID)
	require.NoError(t, err)
	same, err := p.beginPreparedCallCaptureForBestEffort(bestEffortPreparedBatch(t, firstID, packet), firstID)
	require.NoError(t, err)
	require.Same(t, first, same)
	secondBatch := bestEffortPreparedBatch(t, secondID, packet)
	second, err := p.beginPreparedCallCaptureForBestEffort(secondBatch, secondID)
	require.NoError(t, err)
	require.NotEqual(t, first.scope, second.scope)
	require.Empty(t, p.preparedSessions)
	thirdBatch := bestEffortPreparedBatch(t, thirdID, packet)
	_, err = p.beginPreparedCallCaptureForBestEffort(thirdBatch, thirdID)
	require.ErrorContains(t, err, "clock capacity")

	otherPhysical := preparedCallPacket(t, "same", 0, 0, 0)
	otherPhysical.OfflineProvenance.CaptureEpoch = "unexpected-physical-epoch"
	_, err = p.beginPreparedCallCaptureForBestEffort(bestEffortPreparedBatch(t, firstID, otherPhysical), firstID)
	require.ErrorContains(t, err, "physical identity changed")
	require.ErrorContains(t, first.ProcessBatch(secondBatch), "prepared transport owner")
	mixed := bestEffortPreparedBatch(t, firstID, packet, preparedDNSPacket(t, time.Unix(100, 7)))
	require.ErrorContains(t, first.ProcessBatch(mixed), "physical provenance for every packet")
	require.NoError(t, first.ProcessBatch(firstBatch))
	require.NoError(t, second.ProcessBatch(secondBatch))
	firstChild, err := fileCallScope(first.scope, firstBatch.Envelopes[0].Source.ObservationScope)
	require.NoError(t, err)
	secondChild, err := fileCallScope(second.scope, secondBatch.Envelopes[0].Source.ObservationScope)
	require.NoError(t, err)
	firstCall, secondCall := scopedCallKey(firstChild, "same"), scopedCallKey(secondChild, "same")
	require.NotEqual(t, firstCall, secondCall)
	require.Len(t, p.callAggregator.GetCalls(), 2)
	require.NoError(t, first.Finish(t.Context()))
	require.True(t, p.callLifecycle.IsFinalized(firstCall))
	require.False(t, p.callLifecycle.IsFinalized(secondCall))
	require.ErrorContains(t, first.ProcessBatch(firstBatch), "retired")
	third, err := p.beginPreparedCallCaptureForBestEffort(thirdBatch, thirdID)
	require.NoError(t, err, "joined pass releases the existing owner slot")
	require.NoError(t, second.Finish(t.Context()))
	require.NoError(t, third.Finish(t.Context()))
	require.Empty(t, p.preparedBestEffort)
}

func TestBestEffortPreparedCaptureNeverRekeysStartedLegacyAnalysis(t *testing.T) {
	p := bestEffortCaptureTestProcessor(t, 2, false)
	p.callProcessingStarted = true
	require.ErrorContains(t, p.prepareBestEffortCallScopes(), "before packet processing starts")
	require.False(t, p.preparedCallScopes.Load())
	require.Empty(t, p.preparedBestEffort)
}

func TestBestEffortPreparedCaptureReportsRotatingOutputRefusal(t *testing.T) {
	p := bestEffortCaptureTestProcessor(t, 2, false)
	config := DefaultAutoRotateConfig()
	config.Enabled, config.OutputDir = true, filepath.Join(t.TempDir(), "pcap")
	writer, err := NewAutoRotatePcapWriter(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	// A valid writer can lose its configured output path between setup and
	// packet admission. A regular file at that path rejects new PCAP output.
	require.NoError(t, os.Remove(config.OutputDir))
	require.NoError(t, os.WriteFile(config.OutputDir, nil, 0600))
	p.autoRotatePcapWriter = writer
	identity := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "first"}
	at := time.Unix(100, 7).UTC()
	packet := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
	batch := bestEffortPreparedBatch(t, identity, packet)
	capture, err := p.beginPreparedCallCaptureForBestEffort(batch, identity)
	require.NoError(t, err)
	require.ErrorContains(t, capture.ProcessBatch(batch), "write prepared rotating PCAP packet 0")
	legacy := source.FromProtoBatch(&data.PacketBatch{HunterId: batch.SourceID, Sequence: 1, Packets: []*data.CapturedPacket{preparedDNSPacket(t, at)}})
	require.NoError(t, p.processBatchChecked(legacy), "ordinary rolling output still classifies refusal as best-effort")
	p.autoRotatePcapWriter = nil
	require.NoError(t, capture.Finish(t.Context()))
}
