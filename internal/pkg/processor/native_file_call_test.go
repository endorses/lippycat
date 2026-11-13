//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestNativeSinglePassFileChildrenShareClockAndPreserveLiveSibling(t *testing.T) {
	p := preparedCallProcessor(t)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"native.pcapng"}})
	p.SetPacketSource(local)
	require.NoError(t, p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID))
	at := time.Unix(100, 7)
	parent := "replay/native-pass"
	var keys []string
	for _, facts := range []struct{ arg, section, iface uint32 }{{0, 0, 0}, {1, 0, 0}, {1, 1, 0}, {1, 1, 1}} {
		batch := replayCallBatch(t, local.SourceID(), "native-pass", "same", true, at)
		envelope := batch.Envelopes[0]
		envelope.Source.PacketProvenance = &offline.PacketProvenance{}
		scope, err := observationscope.New(observationscope.Facts{NodeID: local.SourceID(), ProducerSessionID: "native-session", CaptureEpoch: "native-pass", InputFile: "same.pcapng", FileArgumentIndex: facts.arg, FileArgumentIndexKnown: true, FileSectionID: facts.section, FileSectionIDKnown: true, FileInterfaceID: facts.iface, FileInterfaceIDKnown: true})
		require.NoError(t, err)
		envelope.Source.ObservationScope = scope
		envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = at, true
		require.NoError(t, p.processBatchChecked(batch))
		child, err := fileCallScope(parent, scope)
		require.NoError(t, err)
		keys = append(keys, scopedCallKey(child, "same"))
	}
	require.Len(t, p.callAggregator.GetCalls(), 4)
	require.Len(t, p.callCorrelator.GetCorrelatedCalls(), 4)
	live := replayCallBatch(t, "remote", "live", "same", false, at)
	require.NoError(t, p.processBatchChecked(live))
	liveKey := scopedCallKey("live", "same")
	for _, key := range keys {
		call, ok := p.callAggregator.GetCall(key)
		require.True(t, ok)
		require.Equal(t, 1, call.PacketCount)
		require.Equal(t, at, p.callAggregator.DecisionTime(key))
	}
	// A file namespace does not create its own retention allowance or clock.
	require.Len(t, p.callCorrelator.analysisClocks, 1)
	p.advanceCallAnalysisScope(parent, at.Add(time.Minute))
	for _, key := range keys {
		require.Equal(t, at.Add(time.Minute), p.callAggregator.DecisionTime(key))
	}
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope(parent))
	for _, key := range keys {
		require.True(t, p.callLifecycle.IsFinalized(key))
	}
	require.False(t, p.callLifecycle.IsFinalized(liveKey))
	p.retireCallAnalysisScope(parent)
	require.Empty(t, p.callCorrelator.analysisClocks)
}

func TestNativeFiniteMultiFileSectionInterfaceCallOutputsStaySeparate(t *testing.T) {
	at := time.Unix(1700000000, 123000000)
	raw := liTestSIPFrame(t, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: same-native\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>;tag=to\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), false)
	var input bytes.Buffer
	// Two sections, each with two interfaces, in the same physical file. Repeating
	// the argument exercises argument identity independently of the path.
	for section := 0; section < 2; section++ {
		writer, err := pcapgo.NewNgWriter(&input, layers.LinkTypeEthernet)
		require.NoError(t, err)
		_, err = writer.AddInterface(pcapgo.NgInterface{LinkType: layers.LinkTypeEthernet, SnapLength: 65535})
		require.NoError(t, err)
		for iface := 0; iface < 2; iface++ {
			require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw), InterfaceIndex: iface}, raw))
		}
		require.NoError(t, writer.Flush())
	}
	path := filepath.Join(t.TempDir(), "multi.pcapng")
	require.NoError(t, os.WriteFile(path, input.Bytes(), 0600))
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir, cfg.FilePattern = true, t.TempDir(), "{callid}.pcap"
	p, err := newTestProcessor(t, Config{ProcessorID: "native-files", ListenAddr: "127.0.0.1:0", PcapWriterConfig: cfg})
	require.NoError(t, err)
	var mu sync.Mutex
	var paths []string
	p.sessionOutputManager.writer.config.OnFileClose = func(path string) { mu.Lock(); paths = append(paths, path); mu.Unlock() }
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "native-files", OfflineFiles: []string{path, path}, BatchSize: 8, BatchBuffer: 8, BufferSize: 8, ProtocolMode: "voip"})
	nativeConfig := voipprocessor.DefaultConfig()
	nativeConfig.ObservationClock = local.ProtocolObservationClock()
	nativeConfig.FileCorrelationIsolation = true
	adapter := voipprocessor.NewSourceAdapter(voipprocessor.New(nativeConfig))
	defer adapter.Close()
	local.SetVoIPProcessor(adapter)
	p.SetPacketSource(local)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, p.Start(ctx))
	require.Empty(t, adapter.ActiveCalls(), "parent EOF must retire every native file child before adapter teardown")
	mu.Lock()
	closed := append([]string(nil), paths...)
	mu.Unlock()
	require.Len(t, closed, 8, "each argument/section/interface owns one physical call output")
	unique := map[string]bool{}
	for _, name := range closed {
		require.False(t, unique[name], fmt.Sprintf("file collision %s", name))
		unique[name] = true
		f, err := os.Open(name)
		require.NoError(t, err)
		reader, err := pcapgo.NewReader(f)
		require.NoError(t, err)
		got, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, raw, got)
		require.True(t, at.Equal(ci.Timestamp))
		_, _, err = reader.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, f.Close())
	}
}

func TestNativeFileDomainsKeepCentralOutputAndCleanupDistinct(t *testing.T) {
	// Activate a real finite source to establish its immutable capture epoch.
	path := filepath.Join(t.TempDir(), "empty.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, f.Close())
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "native-domains", OfflineFiles: []string{path}, BufferSize: 8, BatchBuffer: 8})
	require.NoError(t, local.Start(context.Background()))
	epoch := local.CurrentCaptureEpoch()
	require.NotEmpty(t, epoch)
	clock := local.ProtocolObservationClock()
	at := time.Unix(1700000000, 123000000)
	clock.Advance(at)
	cfg := voipprocessor.DefaultConfig()
	cfg.FileCorrelationIsolation = true
	cfg.ObservationClock = clock
	left, right := voipprocessor.New(cfg), voipprocessor.New(cfg)
	domains := mediaadmission.DefaultConfig()
	domains.InterfaceDomains = map[string]mediaadmission.DomainID{"left": 0, "right": 1}
	adapter, err := voipprocessor.NewScopedSourceAdapter(domains, map[mediaadmission.DomainID]*voipprocessor.SourceAdapter{0: voipprocessor.NewSourceAdapter(left), 1: voipprocessor.NewSourceAdapter(right)}, time.Second)
	require.NoError(t, err)
	defer adapter.Close()
	local.SetVoIPProcessor(adapter)
	p := preparedCallProcessor(t)
	p.SetPacketSource(local)
	require.NoError(t, p.sessionOutputManager.SetCallIDDisplay(displayScopedCallID))
	p.sessionOutputManager.SetVoIPPortCleaner(replayCallPortCleaner{local: local})
	raw := liTestSIPFrame(t, []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: same-domain\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>;tag=to\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), false)
	physical, err := observationscope.New(observationscope.Facts{NodeID: local.SourceID(), ProducerSessionID: "source-session", CaptureEpoch: epoch, InputFile: "identical.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true})
	require.NoError(t, err)
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(raw), Length: len(raw)}
	provenance := &offline.PacketProvenance{SourcePath: "identical.pcapng", Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG}, OriginalCapture: ci, EffectiveCapture: ci, OriginalLinkType: layers.LinkTypeEthernet, EffectiveLinkType: layers.LinkTypeEthernet}
	var children, correlations, paths []string
	for domain, iface := range []string{"left", "right"} {
		packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
		packet.Metadata().CaptureInfo = ci
		info := capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: iface, SourcePath: provenance.SourcePath, Provenance: provenance, ObservationScope: physical, ObservationTime: at, ObservationTimeKnown: true}
		result := adapter.ProcessPacketInfo(info)
		require.NotNil(t, result)
		require.True(t, result.IsVoIPPacket())
		require.Equal(t, "same-domain", result.GetCallID())
		correlation := result.GetCorrelationKey()
		correlations = append(correlations, correlation)
		batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: epoch, Packets: []*data.CapturedPacket{{Data: raw, LinkType: uint32(layers.LinkTypeEthernet), TimestampNs: at.UnixNano(), CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), Metadata: result.GetMetadata()}}})
		require.NoError(t, err)
		result.Release()
		batch.HistoricalReplay = true
		batch.ReplayPass = 1
		envelope := batch.Envelopes[0]
		envelope.Source.Kind = pipeline.SourcePCAPReplay
		envelope.Source.InterfaceName = iface
		envelope.Source.PacketProvenance = provenance
		envelope.Source.ObservationScope = physical
		envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = at, true
		envelope.Source.NativeCallDomain, envelope.Source.NativeCallDomainKnown = uint32(domain), true
		child, owner, err := p.callPacketScope(batch, 0)
		require.NoError(t, err)
		require.Equal(t, "replay/"+epoch, owner)
		expected, err := fileCallScopeFromKey(owner, correlation)
		require.NoError(t, err)
		require.Equal(t, expected, child)
		require.NoError(t, p.processBatchChecked(batch))
		children = append(children, child)
		callKey := scopedCallKey(child, "same-domain")
		p.sessionOutputManager.writer.mu.RLock()
		writer := p.sessionOutputManager.writer.writers[callKey]
		require.NotNil(t, writer)
		paths = append(paths, writer.sipFilePath)
		p.sessionOutputManager.writer.mu.RUnlock()
		_, known := physical.ObservationDomain()
		require.False(t, known, "configured routing must not rewrite physical observation facts")
	}
	require.NotEqual(t, children[0], children[1])
	require.NotEqual(t, correlations[0], correlations[1])
	require.NotEqual(t, paths[0], paths[1])
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope(children[0]))
	_, exists := left.CallScope("same-domain", correlations[0])
	require.False(t, exists)
	_, exists = right.CallScope("same-domain", correlations[1])
	require.True(t, exists, "left child cleanup must preserve right native registry")
	require.False(t, p.callLifecycle.IsFinalized(scopedCallKey(children[1], "same-domain")))
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope("replay/"+epoch))
	_, exists = right.CallScope("same-domain", correlations[1])
	require.False(t, exists)
	for _, path := range paths {
		f, err := os.Open(path)
		require.NoError(t, err)
		reader, err := pcapgo.NewReader(f)
		require.NoError(t, err)
		got, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, raw, got)
		require.True(t, at.Equal(ci.Timestamp))
		_, _, err = reader.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, f.Close())
	}
}

func TestPreparedFileCallScopeIgnoresNativeConfiguredDomainCarrier(t *testing.T) {
	p := preparedCallProcessor(t)
	batch := preparedEventBatch(t, preparedCallPacket(t, "same", 0, 0, 0))
	batch.CallAnalysisOwner = "replay/prepared"
	batch.Envelopes[0].Source.NativeCallDomain, batch.Envelopes[0].Source.NativeCallDomainKnown = 9, true
	child, owner, err := p.callPacketScope(batch, 0)
	require.NoError(t, err)
	expected, err := fileCallScope(batch.CallAnalysisOwner, batch.Envelopes[0].Source.ObservationScope)
	require.NoError(t, err)
	require.Equal(t, batch.CallAnalysisOwner, owner)
	require.Equal(t, expected, child)
}
