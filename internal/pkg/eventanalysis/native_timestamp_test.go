package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func nativeTimeEnvelope(info capture.PacketInfo, missing bool) *pipeline.PacketEnvelope {
	info.Packet.Metadata().CaptureLength = len(info.Packet.Data())
	info.Packet.Metadata().Length = len(info.Packet.Data())
	info.SourcePath = "native-times.pcapng"
	info.ObservationTime = info.Packet.Metadata().Timestamp
	info.ObservationTimeKnown = true
	if missing {
		info.Provenance = &offline.PacketProvenance{Context: offline.CaptureContext{TimestampMissing: true}}
	}
	return captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
}
func TestNativeCaptureTimesSurviveLocalAnalysisAndEOF(t *testing.T) {
	for _, at := range []time.Time{time.Unix(0, 0).UTC(), {}, time.Date(2500, 1, 2, 3, 4, 5, 123, time.UTC), time.Date(0, 1, 2, 3, 4, 5, 123, time.UTC)} {
		for _, path := range []string{"packet", "envelope"} {
			t.Run(at.String()+"/"+path, func(t *testing.T) {
				r, d, sink := testRuntime(t, 16)
				t.Cleanup(r.Close)
				r.cfg.Now = func() time.Time {
					t.Error("supplied native capture time sampled wall fallback")
					return time.Unix(1900000000, 0)
				}
				info := tcpPacket(t, 42000, 443, 100, true, nil, at)
				info.SourcePath = "native.pcapng"
				if path == "packet" {
					require.NoError(t, r.ObservePacket(Source{NodeID: "edge"}, info))
				} else {
					accepted, err := r.ObserveEnvelopesAccepted(Source{NodeID: "edge"}, []*pipeline.PacketEnvelope{nativeTimeEnvelope(info, false)})
					require.NoError(t, err)
					require.Equal(t, []bool{true}, accepted)
				}
				require.True(t, r.clocks[clockdomain.Replay].watermarkKnown)
				require.True(t, at.Equal(r.clocks[clockdomain.Replay].watermark))
				r.EOF()
				require.NoError(t, d.Close(context.Background()))
				count := 0
				for _, ev := range sink.events {
					if e, ok := ev.(events.ConnEvent); ok {
						count++
						require.True(t, at.Equal(e.Envelope().Timestamp), "EOF retains exact native first capture time")
						require.Zero(t, e.Duration)
					}
				}
				require.Equal(t, 1, count)
			})
		}
	}
}
func TestNativeSyntheticTimeDoesNotBecomePhysicalDNSAuthority(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{false: "explicit zero", true: "synthetic zero"}[missing], func(t *testing.T) {
			r, _, _, proofs := dnsCorrelationRuntime(t, false)
			source := Source{NodeID: "edge", CaptureSource: "native"}
			for i, response := range []bool{false, true} {
				from, to, sport, dport := "192.0.2.1", "192.0.2.53", uint16(42000), uint16(18053)
				if response {
					from, to, sport, dport = to, from, dport, sport
				}
				at := time.Time{}.Add(time.Duration(i) * time.Second)
				info, err := eventfixture.NetworkDatagram(from, to, sport, dport, canonicalDNSPayload(t, 42, "query.test", response), at)
				require.NoError(t, err)
				require.NoError(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{nativeTimeEnvelope(info, missing && i == 0)}))
			}
			require.Len(t, *proofs, 2)
			require.Equal(t, !missing, (*proofs)[1].correlated)
			if !missing {
				require.Equal(t, int64(1000), (*proofs)[1].millis)
			}
		})
	}
}
func TestNativeHighWaterIsSeparateFromPhysicalEventTime(t *testing.T) {
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(r.Close)
	at := time.Unix(100, 0)
	first := nativeTimeEnvelope(tcpPacket(t, 42000, 443, 100, true, nil, at), false)
	later := nativeTimeEnvelope(tcpPacket(t, 43000, 443, 100, true, nil, at.Add(-time.Second)), false)
	later.Source.ObservationTime = at.Add(10 * time.Minute)
	require.NoError(t, r.ObserveEnvelopes(Source{NodeID: "edge"}, []*pipeline.PacketEnvelope{first, later}))
	require.True(t, later.Source.ObservationTime.Equal(r.clocks[clockdomain.Replay].watermark))
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
	times := map[uint16]time.Time{}
	for _, ev := range sink.events {
		if e, ok := ev.(events.ConnEvent); ok {
			times[e.Envelope().Flow.SourcePort] = e.Envelope().Timestamp
		}
	}
	require.True(t, at.Equal(times[42000]))
	require.True(t, at.Add(-time.Second).Equal(times[43000]))
}
func TestLegacyWireZeroRetainsUnknownTimeFallback(t *testing.T) {
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(r.Close)
	fallback := time.Unix(1900000000, 123).UTC()
	r.cfg.Now = func() time.Time { return fallback }
	info := tcpPacket(t, 42000, 443, 100, true, nil, time.Time{})
	raw := &data.CapturedPacket{Data: info.Packet.Data(), LinkType: uint32(info.LinkType), Metadata: protocolmeta.Enrich(info.Packet, nil, false)}
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "legacy"}, []*data.CapturedPacket{raw}))
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
	for _, ev := range sink.events {
		if e, ok := ev.(events.ConnEvent); ok {
			require.True(t, fallback.Equal(e.Envelope().Timestamp))
		}
	}
}
func TestNativeFinalByteZeroMarkRemainsAuthoritative(t *testing.T) {
	first := reassemblyMark{captureKnown: true}
	first.ci.Timestamp = time.Unix(100, 0)
	last := reassemblyMark{captureKnown: true}
	last.ci.Timestamp = time.Time{}
	merged := mergeCaptureMarks(first, last)
	require.True(t, merged.ci.Timestamp.IsZero())
	last.ctx.timestampUnavailable = true
	merged = mergeCaptureMarks(first, last)
	require.True(t, merged.ci.Timestamp.IsZero())
	require.True(t, merged.ctx.timestampUnavailable)
}

func TestNativeDNSPreflightSkipsLazyDecoderAndOpaqueMetadata(t *testing.T) {
	payload := canonicalDNSPayload(t, 7, "query.test", false)
	raw := dnsPreflightRaw(t, payload)
	reservation, err := DNSDecodingReservation(payload)
	require.NoError(t, err)
	r, _, _ := dnsRetentionRuntime(t, reservation-1, true, DNSMessageSelectorFunc(func(DNSMessageSelectionInput) bool { t.Error("refused decode reached selector"); return true }))
	r.cfg.Policy.DNS.Ports = []uint16{53}
	calls := 0
	original := gopacket.NewPacket(raw.Data, dnsCountingLocalDecoder{&calls}, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	original.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Time{}, CaptureLength: len(raw.Data), Length: len(raw.Data)}
	// Native ingress has already checked the independent physical prefix.
	// Supplying that fact keeps adapter construction out of this runtime
	// preflight test: an unstamped adapter must inspect the caller's layers.
	checked := gopacket.NewPacket(raw.Data, layers.LinkTypeEthernet, gopacket.Default)
	prefix, known := capture.PacketEncapsulationScope(checked)
	require.True(t, known)
	e := nativeTimeEnvelope(capture.PacketInfo{Packet: original, LinkType: layers.LinkTypeEthernet, NativeEncapsulationScope: prefix}, false)
	require.Zero(t, calls, "fixture construction must leave the caller decoder lazy")
	e.Metadata = &pipeline.Metadata{Protocol: "DNS", SourceIP: "192.0.2.1", DestinationIP: "192.0.2.53", SourcePort: 41000, DestinationPort: 53, Transport: "udp", Encoding: pipeline.MetadataProtobuf, Payload: []byte("not a protobuf application tree")}
	require.NoError(t, r.ObserveEnvelopes(Source{NodeID: "edge"}, []*pipeline.PacketEnvelope{e}))
	require.Zero(t, calls, "dedicated DNS never forces caller decoder")
	require.Positive(t, r.DNSRetentionStats().DecodeRejected)
	require.Zero(t, r.DNSRetentionStats().Peak)
}
func TestLiveReceiveClockMayStartAtGoZero(t *testing.T) {
	r, d, sink := testRuntime(t, 16)
	t.Cleanup(r.Close)
	r.cfg.LiveExpiry = true
	r.cfg.Now = func() time.Time { return time.Time{} }
	at := time.Unix(100, 0).UTC()
	info := tcpPacket(t, 42000, 443, 100, true, nil, at)
	// A physically timed live source uses the live receive clock.
	info.ObservationTimeKnown = true
	require.NoError(t, r.ObservePacket(Source{NodeID: "clock"}, info))
	require.True(t, r.captureReceivedKnown)
	require.True(t, r.captureReceived.IsZero())
	r.expireIdle(time.Time{}.Add(r.cfg.Connections.HalfOpenTimeout))
	require.NoError(t, d.Close(context.Background()))
	count := 0
	for _, ev := range sink.events {
		if e, ok := ev.(events.ConnEvent); ok {
			count++
			require.True(t, at.Equal(e.Envelope().Timestamp))
		}
	}
	require.Equal(t, 1, count)
}
