//go:build all

package hunter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	core "github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func replayAnalysisHunter(t *testing.T) *Hunter {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	clock := observationclock.NewReplay()
	af, err := NewApplicationFilterWithObservationClock(nil, detector.DefaultLimits(), clock)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	policy := eventconfig.Default()
	dns := policy.EffectiveDNS()
	dns.DetectTunneling = true
	policy.DNS = &dns
	r, err := radius.NewCaptureProcessor(radius.CaptureScope{OriginNodeID: "reset-edge"})
	require.NoError(t, err)
	t.Cleanup(r.Close)
	h := &Hunter{ctx: ctx, cancel: cancel, config: Config{HunterID: "reset-edge", OfflineFiles: []string{"pass.pcap"}, EventAnalysis: &policy}, applicationFilter: af, radiusProcessor: r}
	h.dnsProcessor = NewDNSProcessorWithObservationClock(true, clock)
	t.Cleanup(func() { h.dnsProcessor.Stop() })
	return h
}
func TestReplayAnalysisResetClearsDNSAndDetectionWithoutRenewingPolicy(t *testing.T) {
	h := replayAnalysisHunter(t)
	rule := &management.Filter{Id: "original", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
	require.NoError(t, h.applicationFilter.UpdateFiltersChecked([]*management.Filter{rule}))
	packet := matcherSnapshotSIPPacket(t, "alice")
	matched, ids, proof := h.applicationFilter.MatchPacketWithSelectionProof(packet)
	require.True(t, matched)
	clock := h.applicationFilter.detector.ObservationClock()
	clock.Advance(time.Unix(10000, 0))
	beforeDNS := h.dnsProcessor
	require.NotNil(t, beforeDNS.ProcessPacket(dnsLifetimePacket(t, "first.example.test", clock.Now()).Packet))
	require.Len(t, beforeDNS.GetSuspiciousDomains(0, 10), 1)
	originalPolicy := h.applicationFilter.policyGeneration
	remote := &hunterMediaRules{}
	learned := &core.Runtime{}
	h.mediaRules, h.config.LearnedRuntime = remote, learned
	h.signallingSelectionToken = newSelectionLifetime()
	token := h.signallingSelectionToken
	require.NoError(t, h.resetOfflineCaptureAnalysis())
	require.NotSame(t, beforeDNS, h.dnsProcessor)
	require.Empty(t, h.dnsProcessor.GetSuspiciousDomains(0, 10))
	require.True(t, clock.Now().IsZero())
	require.Zero(t, h.applicationFilter.detector.Telemetry().SIPIPPairEntries)
	require.Equal(t, originalPolicy, h.applicationFilter.policyGeneration)
	current, currentIDs := h.applicationFilter.CurrentSelection(proof)
	require.True(t, current)
	require.Equal(t, ids, currentIDs)
	require.Same(t, remote, h.mediaRules)
	require.Same(t, learned, h.config.LearnedRuntime)
	require.Equal(t, token, h.signallingSelectionToken)
	// Earlier replay time is a fresh timeline; the retired owner cannot feed it.
	earlier := time.Unix(-100, 123)
	h.dnsProcessor.ProcessPacket(dnsLifetimePacket(t, "second.example.test", earlier).Packet)
	require.Equal(t, earlier, clock.Now())
	reports := h.dnsProcessor.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 1, reports[0].QueryCount)
	beforeDNS.ProcessPacket(dnsLifetimePacket(t, "late.example.test", time.Unix(20000, 0)).Packet)
	require.Equal(t, earlier, clock.Now())
	require.EqualValues(t, 1, h.dnsProcessor.GetSuspiciousDomains(0, 10)[0].QueryCount)
}
func TestReplayAnalysisResetSeparatesRADIUSEpochAndPreservesLiveDomain(t *testing.T) {
	h := replayAnalysisHunter(t)
	file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
	packet.Metadata().CaptureInfo = ci
	live := h.radiusProcessor.ProcessDomain(clockdomain.Live, packet, reader.LinkType(), "eth0", nil)
	require.NotNil(t, live)
	first := h.radiusProcessor.ProcessDomain(clockdomain.Replay, packet, reader.LinkType(), "eth0", nil)
	require.NotNil(t, first)
	_, before := h.radiusProcessor.Stats()
	require.Equal(t, 2, before.Candidates)
	owner := h.radiusProcessor
	require.NoError(t, h.resetOfflineCaptureAnalysis())
	require.Same(t, owner, h.radiusProcessor)
	_, after := owner.Stats()
	require.Equal(t, 1, after.Candidates)
	packet.Metadata().Timestamp = time.Time{}
	next := owner.ProcessDomain(clockdomain.Replay, packet, reader.LinkType(), "eth0", nil)
	require.NotNil(t, next)
	require.NotEqual(t, first.Scope.Epoch, next.Scope.Epoch)
	require.Equal(t, first.Scope.OperatorScope, next.Scope.OperatorScope)
	raw, ci, err = reader.ReadPacketData()
	require.NoError(t, err)
	response := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
	response.Metadata().CaptureInfo = ci
	result := owner.ProcessDomain(clockdomain.Live, response, reader.LinkType(), "eth0", nil)
	require.NotNil(t, result)
	require.Equal(t, radius.AssociationUnique, result.Association.Status)
	require.Equal(t, live.Scope.Epoch, result.Scope.Epoch)
}
func replayHTTPFactory(t *testing.T) func(context.Context, *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
	t.Helper()
	stream := httpcapture.DefaultHTTPStreamFactoryConfig()
	stream.MaxHeaderBytes = 1024
	framing, err := httpcapture.HunterFramingReservation(stream)
	require.NoError(t, err)
	return func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
		return httpcapture.NewHTTPPacketProcessor(ctx, h, nil, httpcapture.HTTPHunterProcessorConfig{Stream: stream, FramingBytes: framing, Buffer: httpcapture.HunterBufferConfig{MaxBytes: 16 << 20, MaxPackets: 16, MaxSessions: 2, MaxContentBytes: 16 << 20, MaxBodySize: 65536}})
	}
}
func TestReplayAnalysisResetRecreatesOwnedHTTPAndRejectsBrokenFactories(t *testing.T) {
	for _, mode := range []string{"fresh", "nil", "partial-error", "retired"} {
		t.Run(mode, func(t *testing.T) {
			h := replayAnalysisHunter(t)
			create := replayHTTPFactory(t)
			old, err := create(h.ctx, h)
			require.NoError(t, err)
			h.ownedHTTPProcessor, h.packetProcessor = old, old
			t.Cleanup(old.Close)
			injected := errors.New("factory failed")
			var partial *httpcapture.HTTPPacketProcessor
			h.config.HTTPPacketProcessorFactory = func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
				switch mode {
				case "nil":
					return nil, nil
				case "retired":
					return old, nil
				case "partial-error":
					partial, err = create(ctx, h)
					require.NoError(t, err)
					return partial, injected
				default:
					return create(ctx, h)
				}
			}
			err = h.resetOfflineCaptureAnalysis()
			if mode == "fresh" {
				require.NoError(t, err)
				require.NotSame(t, old, h.ownedHTTPProcessor)
				require.Same(t, h.ownedHTTPProcessor, h.packetProcessor)
				t.Cleanup(h.ownedHTTPProcessor.Close)
			} else {
				require.Error(t, err)
				if mode == "partial-error" {
					require.ErrorIs(t, err, injected)
				}
				require.Nil(t, h.ownedHTTPProcessor)
				require.Nil(t, h.packetProcessor)
			}
			// A retired/partially constructed child cannot accept a late packet.
			for _, retired := range []*httpcapture.HTTPPacketProcessor{old, partial} {
				if retired != nil {
					before := retired.GetBufferStats()
					retired.ProcessPacket(httpIngressOriginal(t, 1, "GET / HTTP/1.1\r\n\r\n"))
					require.Equal(t, before, retired.GetBufferStats())
				}
			}
		})
	}
}
func TestReplayAnalysisResetRefusesLiveOrCanceledOwner(t *testing.T) {
	h := replayAnalysisHunter(t)
	before := h.dnsProcessor
	h.config.OfflineFiles = nil
	require.Error(t, h.resetOfflineCaptureAnalysis())
	require.Same(t, before, h.dnsProcessor)
	h.config.OfflineFiles = []string{"pass.pcap"}
	h.cancel()
	require.ErrorIs(t, h.resetOfflineCaptureAnalysis(), context.Canceled)
	require.Same(t, before, h.dnsProcessor)
}
