package source

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/packetview"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	sharedsip "github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

type liveTCPOriginalFilter struct {
	queuedSelectionFilter
	generation uint64
}

func (f *liveTCPOriginalFilter) FragmentPolicyGeneration() uint64 { return f.generation }

func TestLiveTCPOriginalsRequireTheirPhysicalPublicationThroughDequeue(t *testing.T) {
	for _, signalling := range []capturepolicy.SignallingPolicy{capturepolicy.SignallingMatched, capturepolicy.SignallingAll} {
		for _, change := range []string{"current", "before injection", "before seal", "before dequeue"} {
			t.Run(string(signalling)+"/"+change, func(t *testing.T) {
				s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", RetainLiveTCPOriginals: true, BatchSize: 10, BatchBuffer: 1})
				s.ctx = t.Context()
				t.Cleanup(s.radiusProcessor.Close)
				filter := &liveTCPOriginalFilter{queuedSelectionFilter: queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}}}
				s.SetApplicationFilter(filter)
				require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: signalling, Media: capturepolicy.MediaLocal}, nil))
				require.NoError(t, s.bindLiveFragmentPolicyLocked())
				generation := s.fragmentPolicy.current()
				info := retentionTCPInjectionPacket(t)
				record, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
				require.NoError(t, err)
				info.TCPOriginals = []*packetview.OriginalRecord{record}
				info.TCPOriginalOrdinals = []uint64{0}
				membership := []packetview.TCPFragmentCompletion{{Ordinal: 0, Known: true}}
				info.TCPOriginalFragmentCompletions = membership
				proof := packetview.LiveTCPProvenance{CaptureEpoch: "live", PolicyGeneration: generation}
				_, _, direct := filter.MatchPacketWithSelectionProof(info.Packet)
				if change == "before injection" {
					filter.generation++
				}
				completed, released := 0, 0
				s.processTCPInjection(InjectedPacket{
					PacketInfo: info, TCPOriginalsGeneration: generation, LocalSIPSelected: true,
					NativeLiveTCPProvenance: proof,
					LocalSignalling:         &LocalSignallingSelection{Direct: direct},
					AfterProcess:            func() { completed++ }, ReleaseSIPResult: func() { released++ },
				})
				if change == "before seal" {
					filter.generation++
				}
				s.sendBatch()
				require.Len(t, s.batches, 1)
				batch := <-s.batches
				t.Cleanup(batch.RunAfterProcess)
				if change == "before dequeue" {
					filter.generation++
				}
				batch.RunBeforeProcess()
				require.Len(t, batch.Envelopes, 1, "the ordinary SIP verdict still admits the reconstructed packet")
				if change == "current" {
					require.Equal(t, []*packetview.OriginalRecord{record}, batch.Envelopes[0].TCPOriginals)
					require.Equal(t, []uint64{0}, batch.Envelopes[0].TCPOriginalOrdinals)
					require.Equal(t, membership, batch.Envelopes[0].TCPOriginalFragmentCompletions)
					require.Equal(t, proof, batch.Envelopes[0].NativeLiveTCPProvenance)
					require.False(t, batch.Envelopes[0].NativeLiveTCPOriginalsRetired)
				} else {
					require.Empty(t, batch.Envelopes[0].TCPOriginals)
					require.Empty(t, batch.Envelopes[0].TCPOriginalOrdinals)
					require.Empty(t, batch.Envelopes[0].TCPOriginalFragmentCompletions)
					require.Zero(t, batch.Envelopes[0].NativeLiveTCPProvenance)
					require.True(t, batch.Envelopes[0].NativeLiveTCPOriginalsRetired)
				}
				batch.RunAfterProcess()
				require.Equal(t, 1, completed)
				require.Equal(t, 1, released)
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			})
		}
	}
}

func TestDefaultLiveTCPInjectionRequiresOriginalDirectOrCallSelection(t *testing.T) {
	for _, scenario := range []string{"replaced before injection", "removed before consumer", "partial", "sticky", "later sticky ID", "expired call", "reused call", "reused call with direct"} {
		t.Run(scenario, func(t *testing.T) {
			s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", RetainLiveTCPOriginals: true, BatchSize: 1, BatchBuffer: 1})
			s.ctx = t.Context()
			t.Cleanup(s.radiusProcessor.Close)
			filter := &liveTCPOriginalFilter{queuedSelectionFilter: queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}}}
			s.SetApplicationFilter(filter)
			require.NoError(t, s.bindLiveFragmentPolicyLocked())
			cfg := voipprocessor.DefaultConfig()
			var seconds atomic.Int64
			seconds.Store(100)
			cfg.ObservationClock = observationclock.NewLive(func() time.Time { return time.Unix(seconds.Load(), 0) })
			cfg.ApplicationFilter = filter
			proc := voipprocessor.New(cfg)
			t.Cleanup(proc.Close)
			s.SetVoIPProcessor(voipprocessor.NewSourceAdapter(proc))
			info := retentionTCPInjectionPacket(t)
			record, err := packetview.NewOriginalRecord(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
			require.NoError(t, err)
			info.TCPOriginals = []*packetview.OriginalRecord{record}
			event, err := sharedsip.Parse(info.Packet.TransportLayer().LayerPayload(), sharedsip.ParseOptions{})
			require.NoError(t, err)
			result := pipeline.SIPResultFromEvent(event, captureadapter.FromPacketInfo(info, pipeline.SourceLiveCapture))
			meta, lifetime, err := proc.ProcessReassembledSIPResultWithLifetime(result)
			require.NoError(t, err)
			require.NotZero(t, lifetime)
			_, _, direct := filter.MatchPacketWithSelectionProof(info.Packet)
			frozen := &LocalSignallingSelection{Direct: direct}
			if scenario == "replaced before injection" {
				filter.active = capturepolicy.FilterSelectionProof{"first": {7}, "second": {8}}
			}
			if scenario == "sticky" || scenario == "later sticky ID" || scenario == "expired call" || scenario == "reused call" || scenario == "reused call with direct" {
				frozen.Direct = nil
				frozen.Inherited = capturepolicy.FilterSelectionProof{"first": {1}}
				if scenario == "reused call with direct" {
					frozen.Direct = capturepolicy.FilterSelectionProof{"second": {2}}
				}
				// The source has already seen direct observations on this lifetime.
				s.callFilterCache.Store("policy", cachedFilterIDs{proof: direct, filterIDs: []string{"first", "second"}, storedAt: s.ObservationClock().Now()})
			}
			completed := 0
			s.processTCPInjection(InjectedPacket{PacketInfo: info, CallLifetime: lifetime, LocalSIPSelected: true, LocalSignalling: frozen, Metadata: meta,
				TCPOriginalsGeneration: s.fragmentPolicy.current(), AfterProcess: func() { completed++ }})
			if scenario == "replaced before injection" {
				require.Empty(t, s.batches)
				_, exists := s.callFilterCache.Load("policy")
				require.False(t, exists, "retired direct evidence cannot seed call selection")
			} else {
				require.Len(t, s.batches, 1)
				batch := <-s.batches
				switch scenario {
				case "removed before consumer":
					filter.active = nil
				case "partial", "later sticky ID":
					delete(filter.active, "first")
				case "expired call":
					seconds.Add(int64(cfg.CallTimeout / time.Second))
				case "reused call", "reused call with direct":
					proc.FinalizeCallLifetime("policy", lifetime)
					_, replacement, err := proc.ProcessReassembledSIPResultWithLifetime(result)
					require.NoError(t, err)
					require.NotEqual(t, lifetime, replacement)
					s.callFilterCache.Store("policy", cachedFilterIDs{proof: direct, storedAt: s.ObservationClock().Now()})
				}
				batch.RunBeforeProcess()
				switch scenario {
				case "partial", "reused call with direct":
					require.Len(t, batch.Envelopes, 1)
					require.Equal(t, []string{"second"}, batch.Envelopes[0].DirectMatchedFilterIDs)
					require.Empty(t, batch.Envelopes[0].InheritedMatchedFilterIDs)
					require.Equal(t, []*packetview.OriginalRecord{record}, batch.Envelopes[0].TCPOriginals)
				case "sticky":
					require.Len(t, batch.Envelopes, 1)
					require.Empty(t, batch.Envelopes[0].DirectMatchedFilterIDs)
					require.Equal(t, []string{"first"}, batch.Envelopes[0].InheritedMatchedFilterIDs)
					require.Empty(t, batch.Envelopes[0].TCPOriginals)
				default:
					require.Empty(t, batch.Envelopes)
				}
				batch.RunAfterProcess()
			}
			require.Equal(t, 1, completed)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestDefaultLiveTCPInjectionRetainsOnlyCurrentSMSContributors(t *testing.T) {
	s := smsSource(t, []string{"hello"})
	t.Cleanup(s.radiusProcessor.Close)
	filter := &sourceProofFilter{sourcePolicyFilter: sourcePolicyFilter{direct: true}, epoch: 1, target: "alice"}
	s.SetApplicationFilter(filter)
	completed := 0
	send := func(id, text string, part byte) {
		info := smsTCPInfo(t, smsSourcePacket(t, id, text, part))
		_, _, direct := filter.MatchPacketWithSelectionProof(info.Packet)
		require.NotEmpty(t, direct)
		s.processTCPInjection(InjectedPacket{PacketInfo: info, LocalSIPSelected: true, LocalSignalling: &LocalSignallingSelection{Direct: direct}, AfterProcess: func() { completed++ }})
	}
	send("first", "hel", 1)
	require.Equal(t, 1, s.SMSStats().PendingMessages)
	filter.epoch = 2
	send("second", "lo", 2)
	require.Empty(t, s.currentBatch)
	require.Zero(t, s.SMSStats().PendingMessages)
	require.Equal(t, 2, completed)
}

func TestTCPInjectionKeepsOriginalDirectSIPSelection(t *testing.T) {
	for _, boundary := range []string{"injection", "seal", "consumer"} {
		for _, branch := range []string{"re-added ID", "partial direct", "remote survives", "SIP all"} {
			t.Run(boundary+"/"+branch, func(t *testing.T) {
				s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 10, BatchBuffer: 1})
				s.ctx = t.Context()
				t.Cleanup(s.radiusProcessor.Close)
				f := &queuedSelectionFilter{direct: true, active: capturepolicy.FilterSelectionProof{"first": {1}, "second": {2}}}
				s.SetApplicationFilter(f)
				remote := &sourcePolicyResolver{active: true, proof: capturepolicy.RemoteCallAssociation{CallID: "policy", InheritedFilterIDs: []string{"dialog"}}}
				sig := capturepolicy.SignallingMatched
				if branch == "SIP all" {
					sig = capturepolicy.SignallingAll
				}
				require.NoError(t, s.SetCapturePolicies(capturepolicy.CapturePolicies{Signalling: sig, Media: capturepolicy.MediaProcessor}, remote))
				info := retentionTCPInjectionPacket(t)
				info.Interface = "media"
				_, _, original := f.MatchPacketWithSelectionProof(info.Packet)
				release := func() {
					f.active = capturepolicy.FilterSelectionProof{"first": {7}, "second": {8}}
					if branch == "partial direct" {
						f.active["second"] = [32]byte{2}
					}
					remote.active = branch == "remote survives"
				}
				if boundary == "injection" {
					release()
				}
				completions := 0
				s.processTCPInjection(InjectedPacket{PacketInfo: info, DirectSignallingProof: original, RemoteSignallingEvaluated: true, RemoteSignalling: &remote.proof, AfterProcess: func() { completions++ }})
				if boundary == "seal" {
					release()
				}
				s.sendBatch()
				if branch == "re-added ID" && boundary != "consumer" {
					require.Empty(t, s.batches)
				} else {
					require.Len(t, s.batches, 1)
					batch := <-s.batches
					if boundary == "consumer" {
						release()
					}
					batch.RunBeforeProcess()
					if branch == "re-added ID" {
						require.Empty(t, batch.Envelopes)
					} else {
						require.Len(t, batch.Envelopes, 1)
						packet := batch.Envelopes[0]
						switch branch {
						case "remote survives":
							require.Empty(t, packet.DirectMatchedFilterIDs)
							require.Equal(t, []string{"dialog"}, packet.InheritedMatchedFilterIDs)
							require.Equal(t, packet.InheritedMatchedFilterIDs, packet.MatchedFilterIDs)
						case "partial direct":
							require.Equal(t, []string{"second"}, packet.DirectMatchedFilterIDs)
							require.Empty(t, packet.InheritedMatchedFilterIDs)
							require.Equal(t, packet.DirectMatchedFilterIDs, packet.MatchedFilterIDs)
						case "SIP all":
							require.Empty(t, packet.MatchedFilterIDs)
						}
					}
					batch.RunAfterProcess()
				}
				require.Equal(t, 1, completions)
				require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
			})
		}
	}
}
