//go:build hunter || all

package email

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type processorMailClock struct {
	mu  sync.Mutex
	now time.Time
}
type processorMailTicker struct{ ch chan time.Time }

func (c *processorMailClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *processorMailClock) NewTicker(time.Duration) pipeline.Ticker {
	return &processorMailTicker{make(chan time.Time)}
}
func (t *processorMailTicker) C() <-chan time.Time { return t.ch }
func (t *processorMailTicker) Stop()               {}
func (c *processorMailClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type processorMailResult struct {
	info     capture.PacketInfo
	metadata *data.PacketMetadata
}
type processorMailForwarder struct {
	results          chan processorMailResult
	losses           atomic.Uint64
	lossReports      atomic.Uint64
	entered, release chan struct{}
	first            atomic.Bool
}

func (f *processorMailForwarder) ForwardPacketWithMetadata(gopacket.Packet, *data.PacketMetadata, string, layers.LinkType) error {
	panic("original PacketInfo forwarding required")
}
func (f *processorMailForwarder) ForwardEmailPacket(info capture.PacketInfo, m *data.PacketMetadata) error {
	f.results <- processorMailResult{info, m}
	if f.entered != nil && f.first.CompareAndSwap(false, true) {
		close(f.entered)
		<-f.release
	}
	return nil
}
func (f *processorMailForwarder) RecordEmailLoss(_ string, n uint64) {
	f.lossReports.Add(1)
	f.losses.Add(n)
}
func processorMailPacket(t *testing.T, scope observationscope.Scope, seq uint32, syn bool, text string, at time.Time) capture.PacketInfo {
	return processorMailDirectionalPacket(t, scope, seq, syn, false, text, at)
}
func processorMailDirectionalPacket(t *testing.T, scope observationscope.Scope, seq uint32, syn, server bool, text string, at time.Time) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(10, 0, 0, 1), DstIP: net.IPv4(10, 0, 0, 2)}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 25, Seq: seq, SYN: syn, Window: 4096}
	if server {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
	}
	require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, tcp, gopacket.Payload(text)))
	packet := gopacket.NewPacket(b.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(b.Bytes()), Length: len(b.Bytes()) + 8}
	return capture.PacketInfo{Packet: packet, ObservationScope: scope, Interface: scope.InterfaceName(), LinkType: layers.LinkTypeRaw}
}

// Admit commands and their captured server replies before the client body.
// This deliberately does not wait for either parser worker to run.
func processorMailStartData(t *testing.T, p *EmailPacketProcessor, scope observationscope.Scope, seq uint32, commands string, at time.Time) uint32 {
	t.Helper()
	p.ProcessPacket(processorMailPacket(t, scope, seq, true, commands, at))
	responses := ""
	for _, command := range strings.Split(strings.TrimSuffix(commands, "\r\n"), "\r\n") {
		if command == "DATA" {
			responses += "354 continue\r\n"
		} else {
			responses += "250 OK\r\n"
		}
	}
	p.ProcessPacket(processorMailDirectionalPacket(t, scope, seq+40000, false, true, responses, at))
	return seq + 1 + uint32(len(commands))
}
func processorMail(t *testing.T, cfg MailBufferConfig, body bool, f *processorMailForwarder) (*EmailPacketProcessor, *processorMailClock) {
	t.Helper()
	clock := &processorMailClock{now: time.Unix(100, 0)}
	p, err := newEmailPacketProcessor(context.Background(), f, nil, SMTPStreamFactoryConfig{HunterBuffer: cfg, CaptureBody: body, MaxBodySize: 64}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	return p, clock
}
func processorMailTake(t *testing.T, f *processorMailForwarder) processorMailResult {
	t.Helper()
	select {
	case r := <-f.results:
		return r
	case <-time.After(time.Second):
		t.Fatal("missing forwarded mail")
		return processorMailResult{}
	}
}
func TestEmailProcessorCheckedRejectsNegativeLimits(t *testing.T) {
	for _, config := range []SMTPStreamFactoryConfig{
		{MaxGoroutines: -1}, {MaxBodySize: -1}, {MaxPendingBytes: -1}, {CleanupInterval: -time.Nanosecond},
	} {
		p, err := NewEmailPacketProcessorChecked(context.Background(), nil, nil, config)
		require.Error(t, err)
		require.Nil(t, p)
	}
}
func TestEmailProcessorScopedNativeAndOwnerIsolation(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16)}
	p, clock := processorMail(t, MailBufferConfig{}, false, f)
	a, b := mailScope(t, "a"), mailScope(t, "b")
	commands := "MAIL FROM:<one@example.test>\r\nDATA\r\n"
	seq := processorMailStartData(t, p, a, 100, commands, clock.Now())
	prefix := "Subject: scoped\r\n\r\nbody\r\n"
	p.ProcessPacket(processorMailPacket(t, a, seq, false, prefix, clock.Now()))
	p.ProcessPacket(processorMailPacket(t, b, seq+uint32(len(prefix)), false, ".\r\n", clock.Now()))
	// A second capture owner with the same tuple/namespace cannot consume p's raw
	// retention or complete its parser either.
	other, _ := processorMail(t, MailBufferConfig{}, false, &processorMailForwarder{results: make(chan processorMailResult, 4)})
	other.ProcessPacket(processorMailPacket(t, a, seq+uint32(len(prefix)), false, ".\r\n", clock.Now()))
	p.ProcessPacket(processorMailPacket(t, a, seq+uint32(len(prefix)), false, ".\r\n", clock.Now()))
	require.Equal(t, 2, p.GetBufferStats().ActiveBuffers)
	// The unavailable B original precedes A's terminator in capture order.
	require.NoError(t, p.FinishCapture(context.Background()))
	for i := 0; i < 4; i++ {
		result := processorMailTake(t, f)
		require.Equal(t, a, result.info.ObservationScope)
		require.Empty(t, result.metadata.Email.BodyPreview, "body capture must remain opt-in")
		require.EqualValues(t, 5, result.metadata.Email.BodySize)
	}
	require.Empty(t, f.results)
	require.Zero(t, p.GetBufferStats().ActiveBuffers)
}
func TestEmailProcessorScopeFactsAndMirrorDomainProjection(t *testing.T) {
	base := observationscope.Facts{CaptureEpoch: "epoch", ProducerSessionID: "producer", InterfaceName: "a", ObservationDomainKnown: true, ObservationDomain: 7}
	first, err := observationscope.New(base)
	require.NoError(t, err)
	base.InterfaceName = "b"
	second, err := observationscope.New(base)
	require.NoError(t, err)
	f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
	p, c := processorMail(t, MailBufferConfig{}, true, f)
	seq := processorMailStartData(t, p, first, 100, "DATA\r\n", c.Now())
	prefix := "\r\nbody\r\n"
	p.ProcessPacket(processorMailPacket(t, first, seq, false, prefix, c.Now()))
	p.ProcessPacket(processorMailPacket(t, second, seq+uint32(len(prefix)), false, ".\r\n", c.Now()))
	require.Equal(t, "body", processorMailTake(t, f).metadata.Email.BodyPreview)
	processorMailTake(t, f)
	processorMailTake(t, f)
	processorMailTake(t, f)
	require.Empty(t, f.results)
	// Other supplied facts are never erased by physical mirror grouping.
	base.CaptureEpoch = "other"
	third, err := observationscope.New(base)
	require.NoError(t, err)
	i := processorMailPacket(t, third, 100, true, "DATA\r\n", c.Now())
	tcp := i.Packet.TransportLayer().(*layers.TCP)
	k1, err := mailPacketKey(i, tcp)
	require.NoError(t, err)
	i.ObservationScope = second
	k2, err := mailPacketKey(i, tcp)
	require.NoError(t, err)
	require.NotEqual(t, k1, k2)
}
func TestEmailProcessorOverflowDropsWholeGenerationAndReleasesNative(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
	p, c := processorMail(t, MailBufferConfig{MaxSessionPackets: 1, MaxSessions: 1}, true, f)
	scope := mailScope(t, "a")
	prefix := "DATA\r\nSubject: pending\r\n\r\nbody\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, 100, true, prefix, c.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, uint32(101+len(prefix)), false, ".\r\n", c.Now()))
	require.Eventually(t, func() bool { return atomic.LoadInt64(&p.factory.active) == 0 }, time.Second, time.Millisecond)
	require.Equal(t, 1, p.GetBufferStats().ActiveBuffers, "bounded failed-generation barrier retains its slot")
	require.Zero(t, p.GetBufferStats().TotalPackets)
	require.Equal(t, p.GetBufferStats().RetainedSessionBytes, p.GetBufferStats().RetainedBytes, "only failed-generation identity remains")
	require.Positive(t, p.GetBufferStats().RetainedSessionBytes)
	require.EqualValues(t, 2, p.GetBufferStats().LostPackets)
	require.EqualValues(t, 2, f.losses.Load())
	p.generationsMu.Lock()
	require.Len(t, p.generations, 1)
	p.generationsMu.Unlock()
	require.Empty(t, f.results)
	// Replayed old payload and the same opening SYN cannot revive the failed
	// generation or refresh its idle deadline after native pages are released.
	p.ProcessPacket(processorMailPacket(t, scope, 100, true, prefix+".\r\n", c.Now()))
	require.Empty(t, f.results)
	// A fresh generation is admitted after resources are actually released.
	p.ProcessPacket(processorMailPacket(t, scope, 900, true, "MAIL FROM:<fresh@example.test>\r\n", c.Now()))
	require.Equal(t, 1, p.GetBufferStats().TotalPackets)
	require.Empty(t, f.results)
}
func TestEmailProcessorCaptureHighWaterExpiryCannotUseWallOrBackwardTime(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
	p, c := processorMail(t, MailBufferConfig{IdleTimeout: time.Second}, false, f)
	scope := mailScope(t, "offline")
	prefix := "MAIL FROM:<a@example.test>"
	packet := processorMailPacket(t, scope, 100, true, prefix, time.Unix(100, 0))
	packet.SourcePath = "input.pcap"
	p.ProcessPacket(packet)
	c.advance(24 * time.Hour)
	packet = processorMailPacket(t, scope, uint32(101+len(prefix)), false, "\r\n", time.Unix(99, 0))
	packet.SourcePath = "input.pcap"
	p.ProcessPacket(packet)
	require.Zero(t, p.GetBufferStats().ExpiredSessions)
	packet = processorMailPacket(t, scope, uint32(103+len(prefix)), false, "NOOP\r\n", time.Unix(101, 0))
	packet.SourcePath = "input.pcap"
	p.ProcessPacket(packet)
	require.EqualValues(t, 1, p.GetBufferStats().ExpiredSessions)
	require.Eventually(t, func() bool { return p.GetBufferStats().ActiveBuffers <= 1 }, time.Second, time.Millisecond)
	require.Empty(t, f.results)
}
func TestEmailProcessorLateOldRetirementCannotCloseReplacement(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 16), entered: make(chan struct{}), release: make(chan struct{})}
	var once sync.Once
	defer once.Do(func() { close(f.release) })
	p, c := processorMail(t, MailBufferConfig{MaxSessions: 4}, true, f)
	scope := mailScope(t, "a")
	seq := processorMailStartData(t, p, scope, 100, "DATA\r\n", c.Now())
	p.ProcessPacket(processorMailPacket(t, scope, seq, false, "Subject: old\r\n\r\nold\r\n.\r\n", c.Now()))
	select {
	case <-f.entered:
	case <-time.After(time.Second):
		t.Fatal("old forwarder did not enter")
	}
	p.generationsMu.Lock()
	var old *hunterMailGeneration
	for _, g := range p.generations {
		old = g
	}
	p.generationsMu.Unlock()
	require.NotNil(t, old)
	seq = processorMailStartData(t, p, scope, 900, "DATA\r\n", c.Now())
	prefix := "Subject: new\r\n\r\nnew\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, seq, false, prefix, c.Now()))
	p.store.Abort(old.session, "late_old")
	p.ProcessPacket(processorMailPacket(t, scope, seq+uint32(len(prefix)), false, ".\r\n", c.Now()))
	// Release the older active publisher after the replacement exists. Global
	// capture order forbids publishing the replacement ahead of that callback.
	once.Do(func() { close(f.release) })
	found := false
	for i := 0; i < 7; i++ {
		if processorMailTake(t, f).metadata.Email.Subject == "new" {
			found = true
			break
		}
	}
	require.True(t, found)
	once.Do(func() { close(f.release) })
}

func TestEmailProcessorPartialScopeKeepsSuppliedSourceFacts(t *testing.T) {
	scope, err := observationscope.New(observationscope.Facts{NodeID: "node", CaptureEpoch: "epoch"})
	require.NoError(t, err)
	info := processorMailPacket(t, scope, 100, true, "DATA\r\n", time.Unix(100, 0))
	tcp := info.Packet.TransportLayer().(*layers.TCP)
	info.Interface = "a"
	first, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	info.Interface = "b"
	second, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	info.SourcePath = "a.pcap"
	third, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	info.SourcePath = "b.pcap"
	fourth, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	require.NotEqual(t, third, fourth)
	info.SourceIndex = 1
	fifth, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	require.NotEqual(t, fourth, fifth)
	// An existing file name must not suppress missing record-source indices.
	info.ObservationScope, err = observationscope.New(observationscope.Facts{InputFile: info.SourcePath})
	require.NoError(t, err)
	sixth, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	info.SourceIndex++
	seventh, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	require.NotEqual(t, sixth, seventh)
	info.SourceInterfaceID++
	eighth, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	require.NotEqual(t, seventh, eighth)
	facts := eighth.Scope.Facts()
	info.ObservationScope = eighth.Scope
	info.SourceIndex++
	info.SourceInterfaceID++
	explicit, err := mailPacketKey(info, tcp)
	require.NoError(t, err)
	require.Equal(t, facts, explicit.Scope.Facts(), "explicit scope indices remain authoritative")
}
func TestEmailProcessorNativeConflictIncludesIncomingOriginalOnce(t *testing.T) {
	f := &processorMailForwarder{results: make(chan processorMailResult, 8)}
	p, c := processorMail(t, MailBufferConfig{}, false, f)
	scope := mailScope(t, "a")
	prefix := "MAIL FROM:<a@example.test>\r\nDATA\r\nSubject: kept\r\n\r\nbody\r\n"
	p.ProcessPacket(processorMailPacket(t, scope, 100, true, prefix, c.Now()))
	p.ProcessPacket(processorMailPacket(t, scope, 101, false, "X", c.Now()))
	require.EqualValues(t, 2, p.GetBufferStats().LostPackets)
	require.EqualValues(t, 2, f.losses.Load())
	require.EqualValues(t, 1, p.GetBufferStats().AbortedSessions)
	require.Empty(t, f.results)
	require.Eventually(t, func() bool { return atomic.LoadInt64(&p.factory.active) == 0 }, time.Second, time.Millisecond)
	require.Equal(t, 1, p.GetBufferStats().ActiveBuffers)
}
