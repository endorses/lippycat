//go:build processor || tap || all

package processor

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTapDNSResponseAndNoticeUseInstalledLiveClock(t *testing.T) {
	const age = time.Minute
	policy := eventconfig.Default()
	dns := policy.EffectiveDNS()
	dns.DetectTunneling, dns.Threshold, dns.Debounce = true, 0, age
	dns.QueryCorrelation = &dnscapture.CorrelationConfig{MaxAge: age}
	policy.DNS = &dns
	p, err := newTestProcessor(t, Config{ProcessorID: "dns-tap", ListenAddr: "127.0.0.1:0", EventAnalysis: &policy, EventQueueSize: 64})
	require.NoError(t, err)
	var elapsed atomic.Int64
	clock := observationclock.NewLive(func() time.Time { return time.Unix(100, elapsed.Load()) })
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "dns-tap"})
	require.NoError(t, local.SetObservationClock(clock))
	p.SetPacketSource(local)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindDNS, events.KindNotice))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))

	observe := func(path string, id uint16, response bool, at time.Time) {
		wire := &layers.DNS{ID: id, QR: response, Questions: []layers.DNSQuestion{{Name: []byte("observed.example"), Type: layers.DNSTypeTXT, Class: layers.DNSClassIN}}}
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, wire))
		from, to, sp, dp := "192.0.2.1", "192.0.2.53", uint16(41000), uint16(53)
		if response {
			from, to, sp, dp = to, from, dp, sp
		}
		info, err := eventfixture.NetworkDatagram(from, to, sp, dp, buf.Bytes(), at)
		require.NoError(t, err)
		if path == "transport" {
			ci := info.Packet.Metadata().CaptureInfo
			p.emitProtocolEvents("remote", []*data.CapturedPacket{{Data: info.Packet.Data(), TimestampNs: at.UnixNano(),
				LinkType: uint32(info.LinkType), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length), InterfaceName: info.Interface, Metadata: protocolmeta.Enrich(info.Packet, nil, false)}})
			return
		}
		kind := pipeline.SourceLiveCapture
		if path == "replay" {
			kind, info.SourcePath = pipeline.SourcePCAPReplay, "recording.pcap"
		}
		envelope := captureadapter.FromPacketInfo(info, kind)
		p.processBatch(&source.PacketBatch{SourceID: "dns-tap-local", Envelopes: []*pipeline.PacketEnvelope{envelope}})
	}
	at := eventfixture.BaseTime
	paths := []string{"local", "transport", "replay"}
	for _, path := range paths {
		observe(path, 7, false, at)
	}
	for _, path := range paths {
		observe(path, 8, false, at.Add(24*time.Hour))
	}
	elapsed.Store(int64(age - time.Nanosecond))
	for _, path := range paths {
		observe(path, 7, true, at.Add(37*time.Millisecond))
	}
	elapsed.Store(int64(age))
	observe("local", 9, false, at.Add(-time.Hour))
	observe("local", 7, true, at.Add(time.Second))
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var rtts []time.Duration
	var localNotices []events.NoticeEvent
	var otherNotices int
	for _, event := range sink.events {
		switch ev := event.(type) {
		case events.DNSEvent:
			if ev.IsResponse {
				rtts = append(rtts, ev.RTT)
			}
		case events.NoticeEvent:
			if ev.Envelope().NodeID == "dns-tap" && ev.Envelope().Provenance.InputFile == "" {
				localNotices = append(localNotices, ev)
			} else {
				otherNotices++
			}
		}
	}
	require.Equal(t, []time.Duration{37 * time.Millisecond, 0, 0, 0}, rtts)
	require.Len(t, localNotices, 2)
	require.EqualValues(t, 4, localNotices[1].DNS.Queries)
	require.True(t, at.Add(-time.Hour).Equal(localNotices[1].Envelope().Timestamp))
	require.True(t, localNotices[1].Evidence[0].Timestamp.Equal(localNotices[1].Envelope().Timestamp))
	require.Equal(t, 4, otherNotices, "remote and replay advance their debounce independently on capture progress")
}
