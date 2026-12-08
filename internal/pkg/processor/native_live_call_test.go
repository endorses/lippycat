//go:build processor || tap || all

package processor

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNativeLiveCallOutputAndCleanupUseExactPrivateOwner(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "native-live"})
	cfg := voipprocessor.DefaultConfig()
	cfg.LiveCorrelationIsolation = true
	native := voipprocessor.New(cfg)
	adapter := voipprocessor.NewSourceAdapter(native)
	defer adapter.Close()
	local.SetVoIPProcessor(adapter)
	p := preparedCallProcessor(t)
	p.SetPacketSource(local)
	require.NoError(t, p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID))
	p.sessionOutputManager.SetVoIPPortCleaner(replayCallPortCleaner{local: local})
	p.RefreshLocalCallLifecycleObserver()
	raw := liTestSIPFrame(t, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: same-native-live\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>;tag=to\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), false)
	var scopes, correlations, paths []string
	for _, epoch := range []string{"first", "second"} {
		at := time.Unix(1700000000, 123000000)
		packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
		physical, err := observationscope.New(observationscope.Facts{NodeID: local.SourceID(), ProducerSessionID: "source", CaptureEpoch: epoch, InterfaceName: "eth0", IPVersion: 4, EncapsulationKnown: true})
		require.NoError(t, err)
		info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0", ObservationScope: physical}
		result := adapter.ProcessPacketInfo(info)
		require.NotNil(t, result)
		require.True(t, result.IsVoIPPacket())
		batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), Packets: []*data.CapturedPacket{{Data: raw, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), Metadata: result.GetMetadata()}}})
		require.NoError(t, err)
		correlation := result.GetCorrelationKey()
		result.Release()
		batch.Envelopes[0].Source = captureadapter.FromPacketInfo(info).Source
		scope, owner, err := p.callPacketScope(batch, 0)
		require.NoError(t, err)
		require.Equal(t, voip.NativeLiveCallClockOwner, owner)
		expected, err := liveCallScopeFromKey(correlation)
		require.NoError(t, err)
		require.Equal(t, expected, scope)
		require.Equal(t, "live", callScopeOwner(scope))
		require.True(t, callScopeBelongsTo(scope, "live"))
		require.NoError(t, p.processBatchChecked(batch))
		key := scopedCallKey(scope, "same-native-live")
		call, ok := p.callAggregator.GetCall(key)
		require.True(t, ok)
		require.Equal(t, 1, call.PacketCount)
		p.sessionOutputManager.writer.mu.RLock()
		writer := p.sessionOutputManager.writer.writers[key]
		require.NotNil(t, writer)
		paths = append(paths, writer.sipFilePath)
		p.sessionOutputManager.writer.mu.RUnlock()
		scopes = append(scopes, scope)
		correlations = append(correlations, correlation)
		var metadata data.PacketMetadata
		require.NoError(t, proto.Unmarshal(batch.Envelopes[0].Metadata.Payload, &metadata))
		require.Equal(t, "same-native-live", metadata.GetSip().GetCallId(), "private output scope cannot replace wire metadata")
	}
	require.NotEqual(t, scopes[0], scopes[1])
	require.NotEqual(t, paths[0], paths[1])
	require.Len(t, p.callAggregator.GetCalls(), 2)
	require.Empty(t, p.callCorrelator.analysisClocks, "no new replay owners or per-file clocks for live namespaces")
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope(scopes[0]))
	_, exists := native.CallScope("same-native-live", correlations[0])
	require.False(t, exists)
	_, exists = native.CallScope("same-native-live", correlations[1])
	require.True(t, exists)
	require.False(t, p.callLifecycle.IsFinalized(scopedCallKey(scopes[1], "same-native-live")))
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope(scopes[1]))
	_, exists = native.CallScope("same-native-live", correlations[1])
	require.False(t, exists)
}

func TestNativeLiveCallCompletionUsesSourceClockAlongsideTransport(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		t.Run(fmt.Sprintf("scoped=%t", scoped), func(t *testing.T) {
			at := time.Unix(1000, 0)
			var localElapsed, peerElapsed atomic.Int64
			clock := observationclock.NewLive(func() time.Time { return at.Add(time.Duration(localElapsed.Load())) })
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "native"})
			require.NoError(t, local.SetObservationClock(clock))
			cfg := voipprocessor.DefaultConfig()
			cfg.ObservationClock, cfg.LiveCorrelationIsolation = clock, true
			left := voipprocessor.New(cfg)
			adapter := voipprocessor.NewSourceAdapter(left)
			if scoped {
				domains := mediaadmission.DefaultConfig()
				domains.InterfaceDomains = map[string]mediaadmission.DomainID{"left": 0, "right": 1}
				var err error
				adapter, err = voipprocessor.NewScopedSourceAdapter(domains, map[mediaadmission.DomainID]*voipprocessor.SourceAdapter{0: adapter, 1: voipprocessor.NewSourceAdapter(voipprocessor.New(cfg))}, time.Minute)
				require.NoError(t, err)
			}
			defer adapter.Close()
			local.SetVoIPProcessor(adapter)
			p := preparedCallProcessor(t)
			p.SetPacketSource(local)
			peerNow := func() time.Time { return at.Add(time.Hour + time.Duration(peerElapsed.Load())) }
			p.callAggregator.SetClock(peerNow)
			p.callCorrelator.mu.Lock()
			p.callCorrelator.now = peerNow
			p.callCorrelator.mu.Unlock()
			monitor := p.sessionOutputManager.monitor.(*CallCompletionMonitor)
			p.sessionOutputManager.SetVoIPPortCleaner(replayCallPortCleaner{local: local})
			physical, err := observationscope.New(observationscope.Facts{NodeID: local.SourceID(), ProducerSessionID: "capture", CaptureEpoch: "run", InterfaceName: "left", IPVersion: 4, EncapsulationKnown: true})
			require.NoError(t, err)
			const id = "same-live-call"
			prepare := func(callID, method string, timestamp time.Time) (*source.PacketBatch, string) {
				body := ""
				from, to, branch, number := "from", ";tag=to", "initial", 1
				startLine := method + " sip:b@example.test SIP/2.0"
				switch method {
				case "INVITE", "NEW INVITE":
					if method == "NEW INVITE" {
						from, branch = "replacement", "new-initial"
					}
					method, to = "INVITE", ""
					startLine = "INVITE sip:b@example.test SIP/2.0"
					body = "v=0\r\nc=IN IP4 192.0.2.10\r\nm=audio 20000 RTP/AVP 0\r\n"
				case "200 INVITE":
					startLine, method = "SIP/2.0 200 OK", "INVITE"
				case "487 INVITE":
					startLine, method = "SIP/2.0 487 Request Terminated", "INVITE"
				case "BYE":
					branch, number = "hangup", 2
				}
				raw := liTestSIPFrame(t, []byte(fmt.Sprintf("%s\r\nVia: SIP/2.0/UDP example.test;branch=z9hG4bK-%s\r\nCall-ID: %s\r\nFrom: <sip:a@example.test>;tag=%s\r\nTo: <sip:b@example.test>%s\r\nCSeq: %d %s\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s", startLine, branch, callID, from, to, number, method, len(body), body)), false)
				packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
				packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: timestamp, CaptureLength: len(raw), Length: len(raw)}
				info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "left", ObservationScope: physical}
				result := adapter.ProcessPacketInfo(info)
				require.NotNil(t, result)
				defer result.Release()
				batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), Packets: []*data.CapturedPacket{{Data: raw, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: timestamp.UnixNano(), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), Metadata: result.GetMetadata()}}})
				require.NoError(t, err)
				envelope := batch.Envelopes[0]
				envelope.Source = captureadapter.FromPacketInfo(info).Source
				if scoped {
					envelope.Source.NativeCallDomainKnown = true
				}
				return batch, result.GetCorrelationKey()
			}
			if !scoped {
				// Single-child tap may observe terminal signalling before that call
				// ever reaches central aggregation. Its local callback owns grace.
				_, key := prepare("observer-first", "INVITE", at)
				prepare("observer-first", "200 INVITE", at)
				call, ok := left.CallScope("observer-first", key)
				require.True(t, ok)
				_, terminalKey := prepare("observer-first", "BYE", at)
				require.Equal(t, key, terminalKey)
				private, err := liveCallScopeFromKey(key)
				require.NoError(t, err)
				centralKey := scopedCallKey(private, "observer-first")
				var outputCompletions atomic.Int64
				p.callLifecycle.Subscribe(func(event CallFinalizationEvent) {
					if event.CallID == centralKey {
						outputCompletions.Add(1)
					}
				})
				peerElapsed.Store(int64(2 * time.Hour))
				monitor.processPendingClose()
				_, ok = left.CallScope("observer-first", key)
				require.True(t, ok)
				localElapsed.Store(int64(monitor.config.GracePeriod))
				_, ok = left.CallScope("observer-first", key)
				require.False(t, ok, "the native lookup must expire even before central monitor maintenance")
				_, replacementKey := prepare("observer-first", "NEW INVITE", at)
				require.Equal(t, key, replacementKey)
				replacement, ok := left.CallScope("observer-first", key)
				require.True(t, ok)
				require.NotEqual(t, call.Lifetime, replacement.Lifetime)
				// Central output can wait beyond local port expiry for trailing RTP.
				localElapsed.Store(int64(monitor.config.RTPWaitTimeout))
				monitor.processPendingClose()
				require.True(t, p.callLifecycle.IsFinalized(centralKey))
				require.EqualValues(t, 1, outputCompletions.Load())
				remaining, ok := left.CallScope("observer-first", key)
				require.True(t, ok, "delayed central finalization belongs to the old call")
				require.Equal(t, replacement.Lifetime, remaining.Lifetime)
				left.FinalizeCallScopeLifetime("observer-first", key, replacement.Lifetime)
			}
			start := localElapsed.Load()
			firstBatch, correlation := prepare(id, "INVITE", at.Add(12*time.Hour))
			require.NoError(t, p.processBatchChecked(firstBatch))
			scope, err := liveCallScopeFromKey(correlation)
			require.NoError(t, err)
			key := scopedCallKey(scope, id)
			// A transported sender with identical visible IDs cannot take the local clock.
			require.NoError(t, p.processBatchChecked(replayCallBatch(t, local.SourceID(), "run", id, false, at)))
			peerKey := scopedCallKey("live", id)
			require.Equal(t, peerNow(), p.callAggregator.DecisionTime(peerKey))
			require.Equal(t, clock.Now(), p.callAggregator.DecisionTime(key))
			terminal, terminalCorrelation := prepare(id, "487 INVITE", at.Add(-time.Hour))
			require.Equal(t, correlation, terminalCorrelation)
			require.NoError(t, p.processBatchChecked(terminal))
			call, ok := p.callAggregator.GetCall(key)
			require.True(t, ok)
			require.Equal(t, voip.CallStateCancelled, call.State)
			require.True(t, call.LastPacketTime.Equal(at.Add(-time.Hour)))
			monitor.checkEndedCalls()
			monitor.ScheduleClose(peerKey, false)
			require.Len(t, p.callCorrelator.GetCorrelatedCalls(), 2)
			peerElapsed.Store(int64(24 * time.Hour))
			p.callCorrelator.cleanupStaleCalls(20 * time.Minute)
			remaining := p.callCorrelator.GetCorrelatedCalls()
			require.Len(t, remaining, 1)
			require.True(t, remaining[0].LastSeen.Equal(at.Add(-time.Hour)))
			monitor.processPendingClose()
			require.True(t, p.callLifecycle.IsFinalized(peerKey))
			require.False(t, p.callLifecycle.IsFinalized(key))
			localElapsed.Store(start + int64(monitor.config.GracePeriod-time.Nanosecond))
			monitor.processPendingClose()
			_, ok = left.CallScope(id, correlation)
			require.True(t, ok)
			require.Positive(t, left.EndpointAssociationCount())
			localElapsed.Store(start + int64(monitor.config.GracePeriod))
			monitor.checkEndedCalls()
			monitor.processPendingClose()
			require.True(t, p.callLifecycle.IsFinalized(key))
			_, ok = left.CallScope(id, correlation)
			require.False(t, ok, "the central lifecycle cleaner retires the exact native call")
			require.Zero(t, left.EndpointAssociationCount())
		})
	}
}

func TestDelayedNativeCompletionCannotCloseNewCentralWriterGeneration(t *testing.T) {
	p := preparedCallProcessor(t)
	monitor := p.sessionOutputManager.monitor.(*CallCompletionMonitor)
	var elapsed atomic.Int64
	at := time.Unix(1000, 0)
	p.callAggregator.SetClock(func() time.Time { return at.Add(time.Duration(elapsed.Load())) })
	const key = "native-writer"
	writer, err := p.sessionOutputManager.writer.GetOrCreateWriter(key, "alice", "bob")
	require.NoError(t, err)
	lifetime := callregistry.Lifetime{Session: 1, Generation: 1}
	monitor.scheduleCloseReason(key, false, CallFinalizationProtocolComplete, &lifetime)
	require.Equal(t, writer.generation, monitor.pendingClose[key].outputGeneration)
	require.True(t, p.callLifecycle.FinalizeGeneration(key, writer.generation, CallFinalizationManual).Finalized)
	current, err := p.callLifecycle.RestartInvite(key)
	require.NoError(t, err)
	generation := current.Generation()
	current.Release()
	replacement, err := p.sessionOutputManager.writer.GetOrCreateWriter(key, "alice", "bob")
	require.NoError(t, err)
	require.Equal(t, generation, replacement.generation)
	elapsed.Store(int64(monitor.config.GracePeriod))
	monitor.processPendingClose()
	require.False(t, p.callLifecycle.IsFinalized(key))
	reused, err := p.sessionOutputManager.writer.GetOrCreateWriter(key, "alice", "bob")
	require.NoError(t, err)
	require.Same(t, replacement, reused)
	require.Empty(t, monitor.pendingClose)
}
