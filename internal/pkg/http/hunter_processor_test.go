//go:build hunter || tap || all

package http

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type hunterHTTPTestSnapshot struct{ lifetime uint64 }

func (s *hunterHTTPTestSnapshot) Bytes() int { return 16 }
func (s *hunterHTTPTestSnapshot) Intersect(other HTTPSelectionSnapshot, limit int) (HTTPSelectionSnapshot, error) {
	next, ok := other.(*hunterHTTPTestSnapshot)
	if !ok || limit < 16 {
		return nil, fmt.Errorf("snapshot limit")
	}
	token := s.lifetime
	if token != next.lifetime {
		token = 0
	}
	return &hunterHTTPTestSnapshot{token}, nil
}
func (s *hunterHTTPTestSnapshot) IndependentSnapshotSize() int { return 16 }
func (s *hunterHTTPTestSnapshot) IndependentSnapshot(limit int) (HTTPSelectionSnapshot, error) {
	if limit < 16 {
		return nil, fmt.Errorf("snapshot limit")
	}
	return &hunterHTTPTestSnapshot{s.lifetime}, nil
}

type hunterHTTPTestForward struct {
	info    capture.PacketInfo
	guard   func() bool
	release func()
}
type hunterHTTPTestProvider struct {
	lifetime          atomic.Uint64
	mu                sync.Mutex
	packets           [][]byte
	messages          []*data.HTTPMetadata
	pending           []hunterHTTPTestForward
	hold, independent bool
	host              string
	losses            uint64
	incidents         uint64
}

func newHunterHTTPTestProvider() *hunterHTTPTestProvider {
	p := &hunterHTTPTestProvider{}
	p.lifetime.Store(1)
	return p
}
func (p *hunterHTTPTestProvider) HTTPSnapshotSelectionBudget(capture.PacketInfo, int) (int, error) {
	return 16, nil
}
func (p *hunterHTTPTestProvider) SnapshotHTTPSelection(_ capture.PacketInfo, limit int) (HTTPSelectionSnapshot, error) {
	if limit < 16 {
		return nil, fmt.Errorf("snapshot limit")
	}
	return &hunterHTTPTestSnapshot{p.lifetime.Load()}, nil
}
func (p *hunterHTTPTestProvider) HTTPOriginalOwnersBudget(HTTPSelectionSnapshot, int) (int, error) {
	return 64, nil
}
func (p *hunterHTTPTestProvider) SelectHTTPContribution(s, c HTTPSelectionSnapshot, m *types.HTTPMetadata) (HTTPSelectedContribution, error) {
	return p.SelectHTTPOriginalOwners(s, []HTTPOwnerSelection{{Common: c, Metadata: m}}, 64)
}
func (p *hunterHTTPTestProvider) SelectHTTPOriginalOwners(snapshot HTTPSelectionSnapshot, owners []HTTPOwnerSelection, limit int) (HTTPSelectedContribution, error) {
	s := snapshot.(*hunterHTTPTestSnapshot)
	if s.lifetime == 0 || s.lifetime != p.lifetime.Load() {
		return HTTPSelectedContribution{}, nil
	}
	if len(owners) == 0 && !p.independent {
		return HTTPSelectedContribution{}, nil
	}
	for _, o := range owners {
		if o.Common.(*hunterHTTPTestSnapshot).lifetime != s.lifetime || o.Metadata == nil || p.host != "" && !MatchSelectionHost(p.host, o.Metadata) {
			return HTTPSelectedContribution{}, nil
		}
	}
	if limit < 64 {
		return HTTPSelectedContribution{}, fmt.Errorf("proof limit")
	}
	return HTTPSelectedContribution{Bytes: 64, ForwardRetained: func(info capture.PacketInfo, metadata *data.PacketMetadata, guard func() bool, release func()) error {
		current := func() bool { return p.lifetime.Load() == s.lifetime && (guard == nil || guard()) }
		if !current() {
			release()
			return fmt.Errorf("selection revoked")
		}
		if p.hold {
			p.mu.Lock()
			p.pending = append(p.pending, hunterHTTPTestForward{info, current, release})
			p.mu.Unlock()
			return nil
		}
		p.mu.Lock()
		p.packets = append(p.packets, bytes.Clone(info.Packet.Data()))
		if metadata != nil && metadata.Http != nil {
			p.messages = append(p.messages, proto.Clone(metadata.Http).(*data.HTTPMetadata))
		}
		p.mu.Unlock()
		release()
		return nil
	}}, nil
}
func (p *hunterHTTPTestProvider) RecordHTTPLoss(_ string, n uint64) {
	p.mu.Lock()
	p.losses += n
	p.incidents++
	p.mu.Unlock()
}
func (p *hunterHTTPTestProvider) seal() {
	p.mu.Lock()
	pending := p.pending
	p.pending = nil
	p.mu.Unlock()
	for _, f := range pending {
		if f.guard() {
			p.mu.Lock()
			p.packets = append(p.packets, bytes.Clone(f.info.Packet.Data()))
			p.mu.Unlock()
		}
		f.release()
	}
}
func (p *hunterHTTPTestProvider) wire() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	result := make([][]byte, len(p.packets))
	copy(result, p.packets)
	return result
}
func (p *hunterHTTPTestProvider) pendingCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending)
}

func hunterHTTPTestConfig() HTTPHunterProcessorConfig {
	return HTTPHunterProcessorConfig{Buffer: HunterBufferConfig{MaxBytes: 8 << 20, MaxPackets: 256, MaxSessions: 32, MaxContentBytes: 4 << 20, MaxBodySize: 32}, Stream: HTTPStreamFactoryConfig{MaxGoroutines: 16, MaxHeaderBytes: 4096, MaxBodySize: 32, ServerPorts: []uint16{80}}, Reassembly: pipeline.DefaultReassemblyConfig(), FramingBytes: 2 << 20}
}
func hunterHTTPTestProcessor(t *testing.T, provider *hunterHTTPTestProvider, filter *ContentFilter, cfg HTTPHunterProcessorConfig) *HTTPPacketProcessor {
	t.Helper()
	p, err := NewHTTPPacketProcessor(context.Background(), provider, filter, cfg)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	return p
}
func hunterHTTPTestPacket(t *testing.T, server bool, seq uint32, syn bool, payload string) capture.PacketInfo {
	t.Helper()
	src, dst := []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2}
	sport, dport := layers.TCPPort(50000), layers.TCPPort(80)
	if server {
		src, dst = dst, src
		sport, dport = dport, sport
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: src, DstIP: dst, Protocol: layers.IPProtocolTCP}
	tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: seq, SYN: syn, ACK: !syn, Window: 8192}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: true, NoCopy: false})
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, Interface: "eth0"}
}
func waitHTTPHunter(t *testing.T, predicate func() bool) {
	t.Helper()
	require.Eventually(t, predicate, time.Second, time.Millisecond)
}

func TestHTTPHunterProcessorSplitOriginalsAndCoalescedOwnerConjunction(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprint(reject), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.host = "allowed.test"
			filter := NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}})
			p := hunterHTTPTestProcessor(t, provider, filter, hunterHTTPTestConfig())
			first := hunterHTTPTestPacket(t, false, 100, true, "GET /first HTTP/1.1\r\nHo")
			require.False(t, p.ProcessPacket(first))
			require.Empty(t, provider.wire())
			host := "allowed.test"
			if reject {
				host = "rejected.test"
			}
			tail := "st: allowed.test\r\n\r\nGET /second HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
			second := hunterHTTPTestPacket(t, false, 101+uint32(len("GET /first HTTP/1.1\r\nHo")), false, tail)
			p.ProcessPacket(second)
			p.Close()
			wire := provider.wire()
			if reject {
				require.Len(t, wire, 1)
				require.Equal(t, first.Packet.Data(), wire[0], "the original containing accepted and rejected owners must remain whole and be withheld")
			} else {
				require.Equal(t, [][]byte{first.Packet.Data(), second.Packet.Data()}, wire)
			}
			stats := p.GetBufferStats()
			require.Zero(t, stats.RetainedBytes)
			require.Zero(t, stats.RetainedPackets)
			require.Zero(t, stats.ActiveSessions)
		})
	}
}
func TestHTTPHunterProcessorWholeBodyAndChunkTrailerCoverage(t *testing.T) {
	for _, tail := range []string{"3\r\nabc\r\n0\r\nX-End: yes\r\n\r\n", "3\r\nabcXX0\r\n\r\n"} {
		t.Run(fmt.Sprintf("valid_%v", bytes.Contains([]byte(tail), []byte("X-End"))), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
			head := "POST / HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: chunked\r\n\r\n"
			first := hunterHTTPTestPacket(t, false, 1, true, head)
			p.ProcessPacket(first)
			require.Empty(t, provider.wire())
			second := hunterHTTPTestPacket(t, false, uint32(2+len(head)), false, tail)
			p.ProcessPacket(second)
			p.Close()
			if bytes.Contains([]byte(tail), []byte("X-End")) {
				require.Equal(t, [][]byte{first.Packet.Data(), second.Packet.Data()}, provider.wire())
			} else {
				require.Empty(t, provider.wire())
			}
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}
func TestHTTPHunterProcessorCaptureGenerationAndLocalLifetimeIsolation(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprint(remote), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.hold = true
			p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
			info := hunterHTTPTestPacket(t, false, 1, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
			p.ProcessPacket(info)
			waitHTTPHunter(t, func() bool { return provider.pendingCount() == 1 })
			if remote {
				provider.lifetime.Add(1)
			} else {
				p.UpdateContentFilter(NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}))
			}
			provider.seal()
			require.Empty(t, provider.wire())
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
	provider := newHunterHTTPTestProvider()
	provider.host = "allowed.test"
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	first := hunterHTTPTestPacket(t, false, 1, true, "GET / HTTP/1.1\r\nHost: allo")
	capture.StampCapturePolicy(first.Packet, 1)
	p.ProcessPacket(first)
	second := hunterHTTPTestPacket(t, false, uint32(2+len("GET / HTTP/1.1\r\nHost: allo")), false, "wed.test\r\n\r\n")
	capture.StampCapturePolicy(second.Packet, 2)
	p.ProcessPacket(second)
	p.Close()
	require.Empty(t, provider.wire())
}
func TestHTTPHunterProcessorNamespacesAndDirectionIsolation(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	first := hunterHTTPTestPacket(t, false, 1, true, "GET / HTTP/1.1\r\nHost: allo")
	first.SourcePath = "first.pcap"
	first.SourceIndex = 0
	p.ProcessPacket(first)
	alien := hunterHTTPTestPacket(t, false, uint32(2+len("GET / HTTP/1.1\r\nHost: allo")), false, "wed.test\r\n\r\n")
	alien.SourcePath = "second.pcap"
	alien.SourceIndex = 1
	p.ProcessPacket(alien)
	scope, err := observationscope.New(observationscope.Facts{ProducerSessionID: "session", CaptureEpoch: "epoch"})
	require.NoError(t, err)
	other := hunterHTTPTestPacket(t, false, 1, true, "GET /other HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	other.ObservationScope = scope
	other.SourcePath = "third.pcap"
	p.ProcessPacket(other)
	p.Close()
	require.Equal(t, [][]byte{other.Packet.Data()}, provider.wire())
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorUnknownPayloadIndependentEvidenceNeedsNoLocalPositive(t *testing.T) {
	for _, positive := range []bool{false, true} {
		t.Run(fmt.Sprint(positive), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.independent = true
			var filter *ContentFilter
			if positive {
				filter = NewContentFilter(ContentFilterConfig{HostPatterns: []string{"*"}})
			}
			p := hunterHTTPTestProcessor(t, provider, filter, hunterHTTPTestConfig())
			info := hunterHTTPTestPacket(t, false, 1, true, "unknown and incomplete payload")
			p.ProcessPacket(info)
			if positive {
				require.Empty(t, provider.wire())
			} else {
				require.Equal(t, [][]byte{info.Packet.Data()}, provider.wire())
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterProcessorPhysicalTruncationCannotSelectMessages(t *testing.T) {
	for _, tc := range []struct {
		name        string
		shortView   bool
		shortRecord bool
		independent bool
	}{
		{name: "complete selected request"},
		{name: "short capture metadata", shortView: true},
		{name: "short physical record behind a complete view", shortRecord: true},
		{name: "independent raw selection survives", shortView: true, independent: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			filter := NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}})
			provider.host = "allowed.test"
			if tc.independent {
				filter = nil
				provider.independent = true
			}
			processor := hunterHTTPTestProcessor(t, provider, filter, hunterHTTPTestConfig())
			request := hunterHTTPTestPacket(t, false, 100, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
			metadata := request.Packet.Metadata()
			require.False(t, metadata.Truncated, "capture record lengths can be the only indication")
			if tc.shortView {
				metadata.Length += 16
			}
			if tc.shortRecord {
				physical := metadata.CaptureInfo
				physical.Length += 16
				original, err := capture.NewOriginalRecord(request.Packet.Data(), request.LinkType, physical, packetview.Recipe{Version: packetview.Version})
				require.NoError(t, err)
				capture.StampOriginalRecord(request.Packet, original)
			}
			processor.ProcessPacket(request)
			processor.Close()
			if tc.independent || !tc.shortView && !tc.shortRecord {
				require.Equal(t, [][]byte{request.Packet.Data()}, provider.wire())
			} else {
				require.Empty(t, provider.wire())
			}
			if tc.shortView || tc.shortRecord {
				require.Empty(t, provider.messages)
			} else {
				require.Len(t, provider.messages, 1)
			}
			stats := processor.GetBufferStats()
			require.Zero(t, stats.RetainedBytes)
			require.Zero(t, stats.RetainedPackets)
			require.Zero(t, stats.ActiveSessions)
		})
	}
}
func TestHTTPHunterProcessorAdmissionAndShutdownRelease(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	cfg := hunterHTTPTestConfig()
	cfg.Stream.MaxGoroutines = 1
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), cfg)
	p.ProcessPacket(hunterHTTPTestPacket(t, false, 1, true, "GET /waiting HTTP/1.1\r\n"))
	other := hunterHTTPTestPacket(t, false, 1, true, "GET /other HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	other.Interface = "eth1"
	p.ProcessPacket(other)
	require.Equal(t, 1, p.GetBufferStats().ActiveSessions, "refused native worker must release its observer reservation without EOF")
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
	require.Zero(t, p.GetBufferStats().ActiveSessions)
	require.Positive(t, p.GetBufferStats().LostPackets)
}

func TestHTTPHunterProcessorIndependentProbeBeforeMalformedFraming(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.independent = true
	p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
	control := hunterHTTPTestPacket(t, false, 1, true, "")
	p.ProcessPacket(control)
	malformed := hunterHTTPTestPacket(t, false, 2, false, "BROKEN HTTP\r\n\r\n")
	p.ProcessPacket(malformed)
	p.Close()
	require.Equal(t, [][]byte{control.Packet.Data(), malformed.Packet.Data()}, provider.wire())
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorHTTPOnlyCandidatesSurviveIndependentNonmatch(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.host = "allowed.test"
	p := hunterHTTPTestProcessor(t, provider, nil, hunterHTTPTestConfig())
	first := hunterHTTPTestPacket(t, false, 10, true, "GET / HTTP/1.1\r\nHost: allo")
	p.ProcessPacket(first)
	require.Empty(t, provider.wire())
	second := hunterHTTPTestPacket(t, false, uint32(11+len("GET / HTTP/1.1\r\nHost: allo")), false, "wed.test\r\n\r\n")
	p.ProcessPacket(second)
	p.Close()
	require.Equal(t, [][]byte{first.Packet.Data(), second.Packet.Data()}, provider.wire())
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorConflictAfterReaderHandoffRevokesRetainedOriginal(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.hold = true
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	payload := "POST / HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 3\r\n\r\nabc"
	first := hunterHTTPTestPacket(t, false, 1, true, payload)
	p.ProcessPacket(first)
	waitHTTPHunter(t, func() bool { return provider.pendingCount() == 1 })
	// The control retains request header authority; change only the body to prove
	// the store's retained-original comparison runs after reader custody released.
	conflict := hunterHTTPTestPacket(t, false, uint32(2+len(payload)-3), false, "abX")
	p.ProcessPacket(conflict)
	provider.seal()
	p.Close()
	require.Empty(t, provider.wire())
	require.Positive(t, p.GetBufferStats().LostPackets)
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorMalformedClientKeepsHealthyResponseAuthority(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.host = "allowed.test"
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	request := "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
	first := hunterHTTPTestPacket(t, false, 1, true, request)
	p.ProcessPacket(first)
	bad := hunterHTTPTestPacket(t, false, uint32(2+len(request)), false, "INVALID\r\n\r\n")
	p.ProcessPacket(bad)
	response := hunterHTTPTestPacket(t, true, 900, false, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	p.ProcessPacket(response)
	p.Close()
	require.ElementsMatch(t, [][]byte{first.Packet.Data(), response.Packet.Data()}, provider.wire())
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorHEADCaptureOrderAndNoReplyBody(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.host = "allowed.test"
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	request := "HEAD /head HTTP/1.1\r\nHost: allowed.test\r\n\r\nGET /next HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
	first := hunterHTTPTestPacket(t, false, 1, true, request)
	p.ProcessPacket(first)
	response := hunterHTTPTestPacket(t, true, 900, false, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
	p.ProcessPacket(response)
	p.Close()
	require.ElementsMatch(t, [][]byte{first.Packet.Data(), response.Packet.Data()}, provider.wire())
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorScopeFactsAndMirrorNormalization(t *testing.T) {
	info := hunterHTTPTestPacket(t, false, 1, true, "")
	scope, err := observationscope.New(observationscope.Facts{ProducerSessionID: "producer", CaptureEpoch: "epoch", InputFile: "known.pcap", FileSectionID: 2, FileSectionIDKnown: true, ObservationDomain: 7, ObservationDomainKnown: true, InterfaceName: "mirror-a"})
	require.NoError(t, err)
	info.ObservationScope = scope
	info.Interface = "mirror-a"
	info.SourcePath = ""
	tcp := info.Packet.TransportLayer().(*layers.TCP)
	first, err := httpHunterPacketKey(info, tcp)
	require.NoError(t, err)
	require.Equal(t, "known.pcap", first.Scope.InputFile())
	require.True(t, first.Scope.Facts().FileSectionIDKnown)
	info.Interface = "mirror-b"
	facts := scope.Facts()
	facts.InterfaceName = "mirror-b"
	info.ObservationScope, err = observationscope.New(facts)
	require.NoError(t, err)
	second, err := httpHunterPacketKey(info, tcp)
	require.NoError(t, err)
	require.Equal(t, first, second, "an explicit mirror domain groups only physical interfaces")
	facts.FileSectionID++
	info.ObservationScope, err = observationscope.New(facts)
	require.NoError(t, err)
	third, err := httpHunterPacketKey(info, tcp)
	require.NoError(t, err)
	require.NotEqual(t, first, third, "mirror grouping never erases file namespace facts")
}
func TestHTTPHunterProcessorExplicitReservationFailure(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	cfg := hunterHTTPTestConfig()
	cfg.Buffer.MaxContentBytes = 1024
	p := hunterHTTPTestProcessor(t, provider, nil, cfg)
	p.ProcessPacket(hunterHTTPTestPacket(t, false, 1, true, "GET / HTTP/1.1\r\n\r\n"))
	require.Equal(t, HTTPHunterProcessorFixedReservation(cfg), p.GetBufferStats().RetainedBytes)
	require.Zero(t, p.GetBufferStats().ActiveSessions)
	require.Positive(t, p.GetBufferStats().LostPackets)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
	cfg = hunterHTTPTestConfig()
	cfg.FramingBytes = 0
	_, err := NewHTTPPacketProcessor(context.Background(), provider, nil, cfg)
	require.Error(t, err)
}

func TestHTTPHunterProcessorTunnelBytesCannotBorrowPositiveHTTPFields(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.host = "allowed.test"
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	request := "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test\r\n\r\n"
	original := hunterHTTPTestPacket(t, false, 1, true, request)
	p.ProcessPacket(original)
	forgedClient := hunterHTTPTestPacket(t, false, uint32(2+len(request)), false, "GET /forged HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	p.ProcessPacket(forgedClient)
	coalescedReply := hunterHTTPTestPacket(t, true, 900, false, "HTTP/1.1 200 Connection Established\r\n\r\nHTTP/1.1 204 Forged Tunnel\r\n\r\n")
	p.ProcessPacket(coalescedReply)
	p.Close()
	require.Equal(t, [][]byte{original.Packet.Data()}, provider.wire(), "whole originals containing opaque tunnel bytes never inherit preceding HTTP fields")
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
func TestHTTPHunterProcessorStreamCopyQuotaPrecedesNativeDelivery(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	cfg := hunterHTTPTestConfig()
	cfg.FramingBytes, _ = HunterFramingReservation(cfg.Stream)
	cfg.Buffer.MaxContentBytes = cfg.FramingBytes + 4096
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), cfg)
	large := "GET / HTTP/1.1\r\nHost: allowed.test\r\nX-Large: " + string(bytes.Repeat([]byte("x"), 3000)) + "\r\n\r\n"
	p.ProcessPacket(hunterHTTPTestPacket(t, false, 1, true, large))
	p.Close()
	require.Empty(t, provider.wire())
	require.Positive(t, p.GetBufferStats().LostPackets)
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterProcessorFinishCaptureKeepsProducerLeaseUntilSeal(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	provider.hold = true
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	original := hunterHTTPTestPacket(t, false, 1, true, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	p.ProcessPacket(original)
	p.FinishCapture()
	p.FinishCapture()
	require.Equal(t, 1, provider.pendingCount())
	require.Positive(t, p.GetBufferStats().RetainedBytes)
	require.Equal(t, 1, p.GetBufferStats().LeasedPackets)
	provider.seal()
	require.Equal(t, [][]byte{original.Packet.Data()}, provider.wire(), "finishing capture must preserve current selected ownership through producer sealing")
	require.Zero(t, p.GetBufferStats().RetainedBytes)
	require.Zero(t, p.GetBufferStats().ActiveSessions)
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}

func TestHTTPHunterProcessorConfiguredNondefaultServerFirstPort(t *testing.T) {
	for _, configured := range []bool{true, false} {
		t.Run(fmt.Sprint(configured), func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.independent = true
			cfg := hunterHTTPTestConfig()
			cfg.Stream.CaptureBody = true
			if configured {
				cfg.Stream.ServerPorts = []uint16{18080}
			}
			p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{StatusCodes: []string{"200"}}), cfg)
			packetAtPort := func(seq uint32, payload string) capture.PacketInfo {
				info := hunterHTTPTestPacket(t, true, seq, false, payload)
				ip := info.Packet.NetworkLayer().(*layers.IPv4)
				tcp := info.Packet.TransportLayer().(*layers.TCP)
				tcp.SrcPort = 18080
				require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
				buffer := gopacket.NewSerializeBuffer()
				require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(payload)))
				packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: true})
				*packet.Metadata() = *info.Packet.Metadata()
				packet.Metadata().CaptureLength = len(buffer.Bytes())
				packet.Metadata().Length = len(buffer.Bytes())
				info.Packet = packet
				return info
			}
			header := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\n"
			first := packetAtPort(900, header+"ab")
			p.ProcessPacket(first)
			require.Empty(t, provider.wire(), "a server-first response must wait for its complete fixed body")
			second := packetAtPort(uint32(900+len(header)+2), "c")
			p.ProcessPacket(second)
			p.FinishCapture()
			if configured {
				require.Equal(t, [][]byte{first.Packet.Data(), second.Packet.Data()}, provider.wire())
				provider.mu.Lock()
				messages := append([]*data.HTTPMetadata(nil), provider.messages...)
				provider.mu.Unlock()
				require.Len(t, messages, 2)
				for _, m := range messages {
					require.Equal(t, "response", m.Type)
					require.True(t, m.IsServer)
					require.EqualValues(t, 200, m.StatusCode)
					require.Equal(t, "text/plain", m.ContentType)
					require.EqualValues(t, 3, m.BodySize)
					require.Equal(t, []byte("abc"), m.BodyPreview)
				}
			} else {
				require.Empty(t, provider.wire(), "default ports must not classify server-first 18080 as a response direction")
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

func TestHTTPHunterProcessorBoundedBodyKeywordSelection(t *testing.T) {
	for _, tc := range []struct {
		name          string
		capture       bool
		limit         int
		first, second string
		want          bool
	}{
		{"decoded chunk keyword across captured segments", true, 16, "3\r\nnee\r\n", "3\r\ndle\r\n0\r\n\r\n", true},
		{"capture disabled", false, 16, "3\r\nnee\r\n", "3\r\ndle\r\n0\r\n\r\n", false},
		{"keyword beyond bounded preview", true, 3, "3\r\nabc\r\n", "6\r\nneedle\r\n0\r\n\r\n", false},
		{"coalesced next owner cannot supply prior keyword", true, 16, "3\r\nabc\r\n", "0\r\n\r\nPOST /next HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nneedle\r\n0\r\n\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := newHunterHTTPTestProvider()
			provider.independent = true
			cfg := hunterHTTPTestConfig()
			cfg.Stream.CaptureBody = tc.capture
			cfg.Stream.MaxBodySize = tc.limit
			filter := NewContentFilter(ContentFilterConfig{Keywords: []string{"needle"}, CaptureBody: true})
			p := hunterHTTPTestProcessor(t, provider, filter, cfg)
			header := "POST /body HTTP/1.1\r\nHost: allowed.test\r\nTransfer-Encoding: chunked\r\n\r\n"
			first := hunterHTTPTestPacket(t, false, 1, true, header+tc.first)
			p.ProcessPacket(first)
			require.Empty(t, provider.wire(), "partial body never authorizes retained originals")
			second := hunterHTTPTestPacket(t, false, uint32(2+len(header)+len(tc.first)), false, tc.second)
			p.ProcessPacket(second)
			p.FinishCapture()
			if tc.want {
				require.Equal(t, [][]byte{first.Packet.Data(), second.Packet.Data()}, provider.wire())
			} else {
				require.Empty(t, provider.wire())
			}
			p.Close()
			require.Zero(t, p.GetBufferStats().RetainedBytes)
		})
	}
}

type hunterHTTPContextInspector struct {
	reassembly.Stream
	captured chan *hunterHTTPContext
}

func (s *hunterHTTPContextInspector) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, next reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	s.captured <- ac.(*hunterHTTPContext)
	return s.Stream.Accept(tcp, ci, dir, next, start, ac)
}
func TestHTTPHunterProcessorQueuedContextDetachesAncillaryAndInternsRouting(t *testing.T) {
	provider := newHunterHTTPTestProvider()
	p := hunterHTTPTestProcessor(t, provider, NewContentFilter(ContentFilterConfig{HostPatterns: []string{"allowed.test"}}), hunterHTTPTestConfig())
	p.ProcessPacket(hunterHTTPTestPacket(t, false, 100, true, ""))
	native := p.factory.native.(*httpStreamFactory)
	var owner *hunterHTTPConnection
	native.admissionMu.Lock()
	for c := range native.controls {
		owner = c.observer.(*hunterHTTPConnection)
	}
	native.admissionMu.Unlock()
	require.NotNil(t, owner)
	observed := make(chan *hunterHTTPContext, 4)
	owner.Stream = &hunterHTTPContextInspector{Stream: owner.Stream, captured: observed}
	prefix := "GET / HTTP/1.1\r\nHost: "
	first := hunterHTTPTestPacket(t, false, 101, false, prefix)
	p.ProcessPacket(first)
	<-observed
	gap := "allowed."
	tail := hunterHTTPTestPacket(t, false, uint32(101+len(prefix)+len(gap)), false, "test\r\n\r\n")
	ancillary := []any{"captured value"}
	tail.Packet.Metadata().AncillaryData = ancillary
	p.ProcessPacket(tail)
	queued := <-observed
	require.Nil(t, queued.GetCaptureInfo().AncillaryData, "native queued pages retain no caller ancillary backing")
	require.True(t, unsafe.StringData(owner.namespace) == unsafe.StringData(queued.namespace), "queued namespace borrows one charged connection-owned string")
	require.True(t, unsafe.StringData(owner.session.Key().Flow) == unsafe.StringData(queued.key.Flow), "queued flow text reuses its accounted session owner")
	ancillary[0] = "mutated value"
	tail.Packet.Metadata().AncillaryData = []any{[]byte("unknown mutable referent")}
	require.Nil(t, queued.GetCaptureInfo().AncillaryData)
	missing := hunterHTTPTestPacket(t, false, uint32(101+len(prefix)), false, gap)
	p.ProcessPacket(missing)
	<-observed
	p.FinishCapture()
	require.Equal(t, [][]byte{first.Packet.Data(), tail.Packet.Data(), missing.Packet.Data()}, provider.wire())
	p.Close()
	require.Zero(t, p.GetBufferStats().RetainedBytes)
}
