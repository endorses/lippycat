//go:build tui || all

package tui

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestOfflineContinuationLabelCannotReviveAfterObservationExpiry(t *testing.T) {
	protocols := detector.NewReplayWithDefaultSignatures()
	t.Cleanup(protocols.Shutdown)
	flows := newOfflineSIPFlows()
	first := time.Unix(100, 0)
	convert := func(env *pipeline.PacketEnvelope) string {
		protocols.AdvanceObservation(env.CaptureTime)
		flows.advance(protocols.ObservationClock().Now())
		return convertEnvelopeWithRawOwnership(env, nil, protocols, flows, false).Protocol
	}
	sip := offlineSIPPacket(t, 100, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: replay-clock\r\nContent-Length: 0\r\n\r\n"), first)
	require.Equal(t, "SIP", convert(sip))
	continuation := []byte("unrecognized continuation content")
	deadline := first.Add(tcpSIPFlowCacheMaxAge)
	require.Equal(t, "TCP", convert(offlineSIPPacket(t, 200, continuation, deadline)), "expired inheritance must fail before markTCP can refresh it")
	require.Equal(t, "TCP", convert(offlineSIPPacket(t, 300, continuation, first)), "a backward continuation cannot restore the prior SIP label")
	require.Equal(t, deadline, flows.now)
	require.Empty(t, flows.tcp)
}

func TestOfflineContinuationReadDeadlineIsInclusiveForBothTransports(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		flows := newOfflineSIPFlows()
		mark, has := flows.markUDP, flows.isUDP
		if tcp {
			mark, has = flows.markTCP, flows.isTCP
		}
		first := time.Unix(-100, 0)
		flows.advance(first)
		mark("flow")
		flows.advance(first.Add(tcpSIPFlowCacheMaxAge - time.Nanosecond))
		require.True(t, has("flow"))
		flows.advance(first.Add(tcpSIPFlowCacheMaxAge))
		require.False(t, has("flow"), "observational lookups cannot extend the original deadline")
		flows.advance(first)
		require.False(t, has("flow"))
	}
}

func TestOfflineIndexerExpiresDetectionAtCaptureTimeOnEveryPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "detector-clock.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	first := time.Unix(100, 0)
	for i, at := range []time.Time{first, first.Add(5*time.Minute - time.Nanosecond), first.Add(5 * time.Minute)} {
		payload := []byte("unclassified text")
		if i == 0 {
			payload = goldenTLSClientHello()
		}
		raw := goldenTCPPacket(t, 49152, 443, payload)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}, raw))
	}
	require.NoError(t, file.Close())
	global := detector.GetDefaultIfInitialized()
	for pass := range 2 {
		generation := offline.DatasetGeneration(810 + pass)
		session, err := indexOfflineDataset(context.Background(), testOfflineStorage(t), generation, OfflineAnalysisConfig{Inputs: []string{path}, EventCapacity: 16}, nil)
		require.NoError(t, err)
		for i, protocol := range []string{"TLS", "TLS", "TCP"} {
			detail, err := session.Dataset.Detail(context.Background(), offline.Token{Revision: offline.CompletedRevision, Dataset: generation}, offline.PacketID(i))
			require.NoError(t, err)
			require.Equal(t, protocol, detail.Packet.Protocol, "pass %d packet %d", pass, i)
		}
		require.NoError(t, session.Close())
	}
	require.Same(t, global, detector.GetDefaultIfInitialized(), "offline indexing never initializes or replaces the live detector")
}

func TestOfflineProductionProfileIdentifiesObservationClockSemantics(t *testing.T) {
	open := FreezeOfflineOpen([]string{"capture.pcap"}, "tcp", 16)
	require.Contains(t, open.Config.Analysis.AnalysisProfile, "watch-eventanalysis-v2|filter=tcp|policy=")
	defaults, err := resolveOfflineEventOptions(LocalEventAnalysisOptions{})
	require.NoError(t, err)
	require.Contains(t, defaults.AnalysisProfile, "watch-eventanalysis-v2|policy=")
	live, err := resolveLocalEventOptions(LocalEventAnalysisOptions{})
	require.NoError(t, err)
	require.Contains(t, live.AnalysisProfile, "watch-eventanalysis-v1|policy=")
	policy := eventconfig.Default()
	custom := "caller-owned|policy=" + policy.Fingerprint()
	explicit, err := resolveOfflineEventOptions(LocalEventAnalysisOptions{AnalysisProfile: custom, Policy: &policy})
	require.NoError(t, err)
	require.Equal(t, custom, explicit.AnalysisProfile)
}
