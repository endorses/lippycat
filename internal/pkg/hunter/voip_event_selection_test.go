//go:build hunter || all

package hunter

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type voipEventSelectionProbe func(capture.PacketInfo) bool

func (probe voipEventSelectionProbe) ProcessPacket(info capture.PacketInfo) bool { return probe(info) }

func TestVoIPEventFinalUseRechecksPolicyAndDestination(t *testing.T) {
	for _, change := range []string{"unchanged", "remove and recreate", "block destination", "retire source", "cancel callback"} {
		t.Run(change, func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			h.config.VoIPMode, h.config.ForwardMode, h.config.VoIPEventUDPOnly = true, "events", true
			app, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			h.applicationFilter = app
			rules := []*management.Filter{{Id: "direct", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1"}}
			app.UpdateFilters(rules)
			spool, _, _, _ := destinationProductionFixture(t, 0)
			require.NoError(t, h.initializeEventDestinationAccess(spool))
			info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 14000, 23000, []byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7}, time.Unix(1700000000, 0))
			require.NoError(t, err)
			info = eventFixtureInActiveCapture(t, h, info)
			info.Original, err = capture.NewOriginalRecord(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
			require.NoError(t, err)
			matched, ids, tokens := app.MatchPacketLevelWithSelectionProof(info.Packet)
			require.True(t, matched)
			proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(tokens)}
			entered, proceed := make(chan struct{}), make(chan struct{})
			result := make(chan error, 1)
			done := make(chan struct{})
			callbackCtx, cancelCallback := context.WithCancel(t.Context())
			defer cancelCallback()
			var releases int
			h.packetProcessor = voipEventSelectionProbe(func(in capture.PacketInfo) bool {
				close(entered)
				<-proceed
				err := h.ForwardPacketInfoWithSelectionChecksContext(callbackCtx, in, nil, ids, nil, nil, nil, nil, proof, func() { releases++ })
				result <- err
				return false
			})
			go func() { defer close(done); h.analyzeEventPacket(info) }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("native selection did not start")
			}
			// ProcessPacket may call back inline. A queued writer must be able
			// to change authority before the callback re-enters event admission.
			locked := h.eventMu.TryLock()
			if locked {
				switch change {
				case "remove and recreate":
					app.UpdateFilters(nil)
					app.UpdateFilters(rules)
				case "block destination":
					err = spool.BlockDestination(destinationaccess.ReasonOperatorBlock)
				case "retire source":
					err = h.captureManager.Restart(nil)
				case "cancel callback":
					cancelCallback()
				}
				h.eventMu.Unlock()
			}
			close(proceed)
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("native callback did not join")
			}
			require.True(t, locked)
			require.NoError(t, err)
			callbackErr := <-result
			if change == "unchanged" {
				require.NoError(t, callbackErr)
				require.EqualValues(t, 1, h.eventRuntime.Stats().Observed)
				require.EqualValues(t, 1, h.statsCollector.GetMatched())
			} else {
				if change == "cancel callback" {
					require.ErrorIs(t, callbackErr, context.Canceled)
				} else {
					require.ErrorIs(t, callbackErr, voip.ErrDetachedPacketSelectionRejected)
				}
				require.Zero(t, h.eventRuntime.Stats().Observed)
				require.Zero(t, h.statsCollector.GetMatched())
			}
			require.Equal(t, 1, releases)
			require.Empty(t, h.batchQueue)
		})
	}
}

func TestVoIPEventModeRestrictsTCPToOrdinarySelection(t *testing.T) {
	cfg := Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", ForwardMode: "events", VoIPMode: true}
	for _, files := range [][]string{nil, {"fixture.pcap"}} {
		cfg.OfflineFiles = files
		require.NoError(t, cfg.ValidateVoIPEventMode())
		for _, settings := range []struct{ signalling, media string }{{signalling: "all"}, {media: "processor"}} {
			cfg.VoIPSignallingPolicy, cfg.VoIPMediaPolicy = settings.signalling, settings.media
			require.ErrorContains(t, cfg.ValidateVoIPEventMode(), "ordinary matched signalling and local media selection")
		}
		cfg.VoIPSignallingPolicy, cfg.VoIPMediaPolicy = "", ""
		cfg.PreserveTCPOriginals = true
		require.ErrorContains(t, ValidateOfflinePacketDelivery(cfg), "packet forwarding")
		cfg.PreserveTCPOriginals = false
	}
	cfg.OfflineFiles = nil
	cfg.VoIPEventUDPOnly, cfg.EventFallbackToPackets = true, true
	_, err := New(cfg)
	require.ErrorContains(t, err, "without packet fallback")
	cfg.VoIPMode = false
	require.NoError(t, cfg.ValidateVoIPEventMode())
	cfg.VoIPMode, cfg.ForwardMode = true, "packets"
	require.NoError(t, cfg.ValidateVoIPEventMode())

	h, probe := eventCaptureAdmissionHunter(t)
	h.config.VoIPMode, h.config.ForwardMode = true, "events"
	h.applicationFilter, err = NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(h.applicationFilter.Close)
	info, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 1, 2, nil, time.Unix(1700000000, 0))
	require.NoError(t, err)
	info = eventFixtureInActiveCapture(t, h, info)
	require.Nil(t, info.OriginalRecord())
	h.analyzeEventPacket(info)
	require.EqualValues(t, 1, h.statsCollector.ToProto(0).AnalysisLosses)
	info.Packet = nil
	h.analyzeEventPacket(info)
	require.Zero(t, probe.calls.Load())
	require.Zero(t, h.eventRuntime.Stats().Observed)
}

func TestFiniteVoIPEventTCPOriginalsRequireWholeCurrentDirectGroup(t *testing.T) {
	for _, tc := range []struct {
		change     string
		fragmented bool
	}{
		{change: "valid"}, {change: "current empty-policy direct lifetime"}, {change: "duplicate ordinal"},
		{change: "missing contributor"}, {change: "clipped contributor"}, {change: "retired direct rule with current inherited rule"},
		{change: "valid", fragmented: true}, {change: "forged fragment completion", fragmented: true},
		{change: "retired direct rule with current inherited rule", fragmented: true},
	} {
		name := tc.change
		if tc.fragmented {
			name += " with a fragmented segment"
		}
		t.Run(name, func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			h.config.VoIPMode, h.config.ForwardMode, h.config.OfflineFiles = true, "events", []string{"observed.pcap"}
			app, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			h.applicationFilter = app
			directRule := &management.Filter{Id: "direct", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1"}
			inheritedRule := &management.Filter{Id: "inherited", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.2"}
			app.UpdateFilters([]*management.Filter{directRule, inheritedRule})
			if tc.change == "current empty-policy direct lifetime" {
				app.SetNoFilterPolicy(NoFilterPolicyAllow)
				app.UpdateFilters(nil)
			}
			spool, _, _, _ := destinationProductionFixture(t, 0)
			require.NoError(t, h.initializeEventDestinationAccess(spool))
			info := finiteVoIPEventTCPFixture(t, h)
			physical := voipEventTCPObservation(info, info.TCPOriginals[0])
			physical.Provenance = &offline.PacketProvenance{Context: info.Provenance.Context}
			require.True(t, h.prepareVoIPEventInput(physical))
			capture.StampCapturePolicy(info.Packet, capture.CapturePolicyGeneration(physical.Packet))
			if tc.fragmented {
				addFiniteVoIPEventTCPFragmentGroup(t, &info)
				if tc.change == "valid" {
					group, err := verifyFiniteVoIPEventTCPOriginals(info)
					require.NoError(t, err)
					require.Equal(t, 3, group.Len())
					require.EqualValues(t, len(info.TCPOriginals[0].Data())-14-20, group.Record(0).PayloadBytes)
					require.EqualValues(t, 64-20, group.Record(1).PayloadBytes)
					require.True(t, group.Record(0).ACK)
					require.False(t, group.Record(1).ACK)
				}
			}
			matched, _, tokens := app.MatchPacketLevelWithSelectionProof(info.Packet)
			require.True(t, matched)
			direct, inherited := []string{"direct"}, []string{"inherited"}
			proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"direct": tokens["direct"]}, Owners: []pipeline.SelectionTokenSet{{"inherited": tokens["inherited"]}}}
			switch tc.change {
			case "current empty-policy direct lifetime":
				direct, inherited = nil, nil
				proof = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(tokens)}
			case "duplicate ordinal":
				info.TCPOriginalOrdinals[1] = info.TCPOriginalOrdinals[0]
			case "missing contributor":
				info.TCPOriginals = info.TCPOriginals[:1]
				info.TCPOriginalOrdinals = info.TCPOriginalOrdinals[:1]
			case "clipped contributor":
				first := info.TCPOriginals[0]
				ci := first.CaptureInfo()
				ci.Length++
				info.TCPOriginals[0], err = capture.NewOriginalRecord(first.Data(), first.LinkType(), ci, first.Recipe())
				require.NoError(t, err)
			case "forged fragment completion":
				info.TCPOriginalFragmentCompletions[0].Ordinal = info.TCPOriginalOrdinals[2]
			case "retired direct rule with current inherited rule":
				app.UpdateFilters([]*management.Filter{inheritedRule})
			}
			releases := 0
			release := func() { releases++ }
			err = h.ForwardPacketInfoWithTCPOriginalsContext(t.Context(), info, nil, direct, inherited, nil, nil, nil, proof, release, release)
			if tc.change == "valid" || tc.change == "current empty-policy direct lifetime" {
				require.NoError(t, err)
				require.EqualValues(t, len(info.TCPOriginals), h.eventRuntime.Stats().Observed)
				require.EqualValues(t, len(info.TCPOriginals), h.statsCollector.GetMatched())
			} else {
				require.ErrorIs(t, err, voip.ErrDetachedPacketSelectionRejected)
				require.Zero(t, h.eventRuntime.Stats().Observed)
				require.Zero(t, h.statsCollector.GetMatched())
			}
			require.Equal(t, 2, releases)
			require.Empty(t, h.batchQueue)
		})
	}
}

func addFiniteVoIPEventTCPFragmentGroup(t *testing.T, info *capture.PacketInfo) {
	t.Helper()
	first, last := info.TCPOriginals[0], info.TCPOriginals[1]
	tcp := packetview.DecodeOuter(first.Data(), first.LinkType()).Packet.TransportLayer().(*layers.TCP)
	frames := eventfixture.TCPFragmentFrames(t, false, 2, tcp.Seq, tcp.Payload)
	var fragments []*packetview.OriginalRecord
	for _, frame := range [][]byte{frames[1], frames[0]} {
		ci := first.CaptureInfo()
		ci.CaptureLength, ci.Length = len(frame), len(frame)
		record, err := capture.NewOriginalRecord(frame, first.LinkType(), ci, first.Recipe())
		require.NoError(t, err)
		fragments = append(fragments, record)
	}
	info.TCPOriginals = append(fragments, last)
	info.TCPOriginalOrdinals = []uint64{0, 1, 2}
	info.TCPOriginalFragmentCompletions = []packetview.TCPFragmentCompletion{{Ordinal: 1, Known: true}, {Ordinal: 1, Known: true}, {}}
	info.Provenance.PhysicalOrdinal = 2
}

func TestLiveVoIPEventTCPOriginalsRequireCurrentPhysicalGeneration(t *testing.T) {
	for _, tc := range []struct {
		change     string
		fragmented bool
	}{
		{change: "valid out of order"}, {change: "retired physical policy"}, {change: "wrong capture epoch"},
		{change: "wrong completion"}, {change: "known handle mismatch"}, {change: "duplicate ordinal"}, {change: "forged fragment membership"},
		{change: "valid out of order", fragmented: true}, {change: "retired physical policy", fragmented: true},
		{change: "wrong completion", fragmented: true}, {change: "known handle mismatch", fragmented: true},
	} {
		name := tc.change
		if tc.fragmented {
			name += " with a fragmented segment"
		}
		t.Run(name, func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			h.config.VoIPMode, h.config.ForwardMode = true, "events"
			require.True(t, h.RetainLiveVoIPEventTCPOriginals())
			require.False(t, h.PreserveLiveTCPOriginals())
			app, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(app.Close)
			h.applicationFilter = app
			rule := &management.Filter{Id: "direct", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1"}
			app.UpdateFilters([]*management.Filter{rule})
			spool, _, _, _ := destinationProductionFixture(t, 0)
			require.NoError(t, h.initializeEventDestinationAccess(spool))
			epoch := h.captureManager.ActiveCaptureEpoch()
			info := finiteVoIPEventTCPFixture(t, h)
			if tc.fragmented {
				addFiniteVoIPEventTCPFragmentGroup(t, &info)
			}
			info.Interface, info.SourcePath, info.Provenance = "native", "", nil
			info.ObservationScope, err = observationscope.New(observationscope.Facts{NodeID: h.config.HunterID, CaptureEpoch: epoch, InterfaceName: info.Interface})
			require.NoError(t, err)
			info.NativeEncapsulationScope, _ = capture.OriginalPacketEncapsulation(info.TCPOriginals[len(info.TCPOriginals)-1])
			require.True(t, info.NativeEncapsulationScope.Available())
			live := packetview.LiveTCPProvenance{CaptureEpoch: epoch, PolicyGeneration: 1, HandleIndex: 5, CompletionOrdinal: 0}
			if tc.fragmented {
				live.CompletionOrdinal = 2
			} else {
				// The final sequence member was first on the physical capture handle.
				info.TCPOriginals[0], info.TCPOriginals[1] = info.TCPOriginals[1], info.TCPOriginals[0]
			}
			require.True(t, h.captureManager.LiveFragmentPolicyCurrent(live.PolicyGeneration))
			unstamped := voipEventTCPObservation(info, info.TCPOriginals[0])
			require.False(t, h.prepareVoIPEventInput(unstamped), "bytes alone do not prove physical receive generation")
			// Use a normally admitted UDP record to establish the parser generation;
			// the live TCP group must separately carry the native physical generation.
			udp, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, nil, eventfixture.BaseTime)
			require.NoError(t, err)
			udp = eventFixtureInActiveCapture(t, h, udp)
			udp.Original, err = capture.NewOriginalRecord(udp.Packet.Data(), udp.LinkType, udp.Packet.Metadata().CaptureInfo, packetview.Recipe{Version: packetview.Version})
			require.NoError(t, err)
			require.True(t, h.prepareVoIPEventInput(udp))
			capture.StampCapturePolicy(info.Packet, capture.CapturePolicyGeneration(udp.Packet))
			matched, ids, tokens := app.MatchPacketLevelWithSelectionProof(info.Packet)
			require.True(t, matched)
			proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(tokens)}
			switch tc.change {
			case "retired physical policy":
				app.UpdateFilters([]*management.Filter{rule, {Id: "irrelevant", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "203.0.113.1"}})
				stillSelected, _, _ := app.CurrentLocalSelection(proof)
				require.True(t, stillSelected)
				require.False(t, h.captureManager.LiveFragmentPolicyCurrent(live.PolicyGeneration))
			case "wrong capture epoch":
				live.CaptureEpoch = "retired"
			case "wrong completion":
				live.CompletionOrdinal++
			case "known handle mismatch":
				facts := info.ObservationScope.Facts()
				facts.LiveHandleIndexKnown, facts.LiveHandleIndex = true, live.HandleIndex+1
				info.ObservationScope, err = observationscope.New(facts)
				require.NoError(t, err)
			case "duplicate ordinal":
				info.TCPOriginalOrdinals[1] = info.TCPOriginalOrdinals[0]
			case "forged fragment membership":
				info.TCPOriginalFragmentCompletions = []packetview.TCPFragmentCompletion{{Known: true}, {}}
			}
			released := 0
			err = h.ForwardLiveTCPOriginals(info, nil, live, ids, nil, nil, nil, nil, proof, func() { released++ })
			if tc.change == "valid out of order" {
				require.NoError(t, err)
				require.EqualValues(t, len(info.TCPOriginals), h.eventRuntime.Stats().Observed)
				require.EqualValues(t, len(info.TCPOriginals), h.statsCollector.GetMatched())
			} else {
				require.ErrorIs(t, err, voip.ErrDetachedPacketSelectionRejected)
				require.Zero(t, h.eventRuntime.Stats().Observed)
				require.Zero(t, h.statsCollector.GetMatched())
			}
			require.Equal(t, 1, released)
			require.Empty(t, h.batchQueue)
		})
	}
}

func finiteVoIPEventTCPFixture(t *testing.T, h *Hunter) capture.PacketInfo {
	t.Helper()
	const name = "observed.pcap"
	scope, err := observationscope.New(observationscope.Facts{
		NodeID: h.config.HunterID, CaptureEpoch: h.captureManager.ActiveCaptureEpoch(), InputFile: name, FileArgumentIndexKnown: true,
	})
	require.NoError(t, err)
	payload := eventfixture.DialogMessage("origin", "tcp-observed", "INVITE sip:peer@example.invalid SIP/2.0", "peer", "z9hG4bK-1", "1 INVITE", "", "")
	at := time.Unix(1_700_000_000, 0)
	const base = 100
	cut := len(payload) / 2
	frame := func(seq uint32, data []byte, at time.Time) (gopacket.Packet, gopacket.CaptureInfo) {
		raw := eventfixture.TCPFragmentFixtureWholeFrame(t, false, 1, seq, data)
		ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
		packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.NoCopy)
		packet.Metadata().CaptureInfo = ci
		return packet, ci
	}
	first, ci1 := frame(base, payload[:cut], at)
	second, ci2 := frame(base+uint32(cut), payload[cut:], at.Add(-time.Millisecond))
	logical, logicalCI := frame(base, payload, ci2.Timestamp)
	recipe := packetview.Recipe{Version: packetview.Version}
	a, err := capture.NewOriginalRecord(first.Data(), layers.LinkTypeEthernet, ci1, recipe)
	require.NoError(t, err)
	b, err := capture.NewOriginalRecord(second.Data(), layers.LinkTypeEthernet, ci2, recipe)
	require.NoError(t, err)
	link := layers.LinkTypeEthernet
	return capture.PacketInfo{
		Packet: logical, LinkType: link, Interface: name, SourcePath: name, ObservationScope: scope,
		TCPOriginals: []*packetview.OriginalRecord{a, b}, TCPOriginalOrdinals: []uint64{0, 1},
		Provenance: &offline.PacketProvenance{
			Derived: true, SourcePath: name, PhysicalOrdinal: 1, OriginalCapture: ci2, EffectiveCapture: logicalCI,
			OriginalLinkType: link, EffectiveLinkType: link,
			Context: offline.CaptureContext{Format: offline.CaptureFormatPCAP, LinkType: uint32(link), TimestampResolutionExponent: 9},
		},
	}
}

func TestVoIPEventProfilesBindRelevantNativeSettings(t *testing.T) {
	config := Config{VoIPMode: true, ForwardMode: "events", VoIPEventUDPOnly: true, OfflineFiles: []string{"fixture.pcap"}}
	limits := capture.DefaultOfflineReaderLimits()
	config.OfflineReaderLimits = &limits
	stream := voip.DefaultConfig()
	fingerprint := func() string {
		config.BindVoIPEventNativeSelection(*stream)
		h := Hunter{config: config, voipEventPolicy: config.voipEventPolicyDigest()}
		return h.voipEventAnalysisFingerprint("base")
	}
	udp := fingerprint()
	require.Contains(t, udp, "voip-selected-udp-v2:")
	config.VoIPSignallingPolicy = string(voip.SignallingAll)
	legacy := fingerprint()
	legacyPolicy := config.voipEventPolicyDigest()
	legacyDigest := sha256.Sum256(append([]byte("base\x00voip-selected-udp-v1\x00"), legacyPolicy[:]...))
	require.Equal(t, fmt.Sprintf("voip-selected-udp-v1:%x", legacyDigest), legacy)
	config.VoIPSignallingPolicy = ""
	stream.CallExpirationTime += time.Second
	require.NotEqual(t, udp, fingerprint())
	stream.CallExpirationTime -= time.Second
	stream.MaxStreams++
	require.Equal(t, udp, fingerprint())
	limits.MaxTempBytes++
	require.NotEqual(t, udp, fingerprint())
	config.VoIPEventUDPOnly = false
	tcp := fingerprint()
	require.Contains(t, tcp, "voip-selected-finite-tcp-v3:")
	stream.CallExpirationTime += time.Second
	require.NotEqual(t, tcp, fingerprint())
	stream.CallExpirationTime -= time.Second
	stream.TCPSIPIdleTimeout += time.Second
	require.NotEqual(t, tcp, fingerprint())
	stream.TCPSIPIdleTimeout -= time.Second
	require.Equal(t, tcp, fingerprint())
	limits.MaxTempBytes++
	require.NotEqual(t, tcp, fingerprint())
	limits.MaxTempBytes--
	config.voipEventIPv4Defrag.MaxFragmentsPerDatagram++
	require.NotEqual(t, tcp, fingerprint())
	config.voipEventIPv4Defrag.MaxFragmentsPerDatagram--
	config.voipEventIPv6Defrag.MaxFragmentsPerDatagram++
	require.NotEqual(t, tcp, fingerprint())
	config.voipEventIPv6Defrag.MaxFragmentsPerDatagram--
	config.OfflineFiles = nil
	live := fingerprint()
	require.Contains(t, live, "voip-selected-live-tcp-v3:")
	config.voipEventIPv6Defrag.MaxFragmentsPerDatagram++
	require.NotEqual(t, live, fingerprint())
	config.voipEventIPv6Defrag.MaxFragmentsPerDatagram--
	config.Snaplen = 1536
	require.NotEqual(t, live, fingerprint())
	config.Snaplen = 0
	stream.MaxStreams++
	require.NotEqual(t, live, fingerprint())
	stream.MaxStreams--
	require.Equal(t, live, fingerprint())
	config.OfflineFiles = []string{"fixture.pcap"}
	require.Equal(t, tcp, fingerprint())
}

func TestVoIPEventProfileBindsImmutableNativeSelection(t *testing.T) {
	cfg := Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", VoIPMode: true, VoIPEventUDPOnly: true, ForwardMode: "events", EventDeliveryProfile: "memory_only"}
	stream := voip.DefaultConfig()
	stream.SMS.Keywords = []string{"two", "one"}
	cfg.BindVoIPEventNativeSelection(*stream)
	h, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	original := h.eventSessionPolicy("").AnalysisFingerprint
	stream.SMS.Keywords[0] = "three"
	require.Equal(t, original, h.eventSessionPolicy("").AnalysisFingerprint)
	cfg.BindVoIPEventNativeSelection(*stream)
	other, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, other.Close()) })
	require.NotEqual(t, original, other.eventSessionPolicy("").AnalysisFingerprint)
}
