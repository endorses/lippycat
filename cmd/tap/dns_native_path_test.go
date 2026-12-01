//go:build tap || all

package tap

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func tapNativeDNSMessage(t *testing.T, name string) []byte {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, (&layers.DNS{ID: 71, RD: true, Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}).SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}))
	return append([]byte(nil), buffer.Bytes()...)
}
func tapNativeDNSFrame(t *testing.T, name string) []byte {
	message := tapNativeDNSMessage(t, name)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...)
}
func tapNativeDNSInput(t *testing.T, path string, udp bool, chunks ...[]byte) ([][]byte, []time.Time) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	var frames [][]byte
	var times []time.Time
	if !udp {
		chunks = append([][]byte{nil}, chunks...)
	}
	sequence := uint32(1000)
	for i, payload := range chunks {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		var transport gopacket.SerializableLayer
		if udp {
			ip.Protocol = layers.IPProtocolUDP
			layer := &layers.UDP{SrcPort: 42000, DstPort: 15353}
			require.NoError(t, layer.SetNetworkLayerForChecksum(ip))
			transport = layer
		} else {
			ip.Protocol = layers.IPProtocolTCP
			layer := &layers.TCP{SrcPort: 42000, DstPort: 15353, Seq: sequence, SYN: i == 0, ACK: i != 0, Window: 65535}
			require.NoError(t, layer.SetNetworkLayerForChecksum(ip))
			transport = layer
		}
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, transport, gopacket.Payload(payload)))
		frame := append([]byte(nil), buffer.Bytes()...)
		at := time.Unix(100+int64(i), 654321)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame))
		frames = append(frames, frame)
		times = append(times, at)
		sequence += uint32(len(payload))
		if !udp && i == 0 {
			sequence++
		}
	}
	require.NoError(t, file.Close())
	return frames, times
}

func TestTapNativeDNSLocalDomainConjoinsOrdinarySelection(t *testing.T) {
	for _, tc := range []struct {
		name, policy, remote, kind, domain        string
		udp, udpOnly, coalesced, incomplete, want bool
		passes                                    uint32
		withdraw, readd, quota                    bool
	}{
		{name: "UDP local match", policy: "allow", domain: "selected.test", udp: true, want: true},
		{name: "UDP local miss", policy: "allow", domain: "blocked.test", udp: true},
		{name: "TCP split local match", policy: "allow", domain: "selected.test", want: true},
		{name: "withdraw after captured TCP prefix", policy: "deny", remote: "selected.test", domain: "selected.test", withdraw: true},
		{name: "remove and readd after captured TCP prefix", policy: "deny", remote: "selected.test", domain: "selected.test", withdraw: true, readd: true},
		{name: "selected originals exceed forwarding allowance", policy: "allow", domain: "selected.test", quota: true},
		{name: "no filters deny", policy: "deny", domain: "selected.test"},
		{name: "remote IP with local match", policy: "deny", remote: "192.0.2.1", kind: "ip", domain: "selected.test", want: true},
		{name: "remote IP cannot bypass local miss", policy: "deny", remote: "192.0.2.1", kind: "ip", domain: "blocked.test"},
		{name: "remote domain and local match", policy: "deny", remote: "selected.test", domain: "selected.test", want: true},
		{name: "local domain cannot bypass remote miss", policy: "deny", remote: "other.test", domain: "selected.test"},
		{name: "coalesced local miss", policy: "allow", domain: "selected.test", coalesced: true},
		{name: "incomplete with remote IP", policy: "deny", remote: "192.0.2.1", kind: "ip", domain: "selected.test", incomplete: true},
		{name: "UDP only accepts UDP", policy: "allow", domain: "selected.test", udp: true, udpOnly: true, want: true},
		{name: "UDP only refuses TCP", policy: "allow", domain: "selected.test", udpOnly: true},
		{name: "two finite passes", policy: "allow", domain: "selected.test", passes: 2, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, tc.policy)
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			frame := tapNativeDNSFrame(t, tc.domain)
			chunks := [][]byte{frame[:3], frame[3:]}
			if tc.udp {
				chunks = [][]byte{tapNativeDNSMessage(t, tc.domain)}
			}
			if tc.coalesced {
				chunks = [][]byte{append(frame, tapNativeDNSFrame(t, "blocked.test")...)}
			}
			if tc.incomplete {
				chunks = chunks[:1]
			}
			originals, timestamps := tapNativeDNSInput(t, input, tc.udp, chunks...)
			filterFile := filepath.Join(dir, "managed", "filters.yaml")
			require.NoError(t, os.Mkdir(filepath.Dir(filterFile), 0700))
			if tc.remote != "" {
				kind := management.FilterType_FILTER_DNS_DOMAIN
				if tc.kind == "ip" {
					kind = management.FilterType_FILTER_IP_ADDRESS
				}
				require.NoError(t, filtering.WriteFile(filterFile, map[string]*management.Filter{"remote": {Id: "remote", Type: kind, Pattern: tc.remote, Enabled: true}}))
			}
			config := processor.Config{ProcessorID: "native-dns-tap", ListenAddr: "127.0.0.1:0", FilterFile: filterFile, WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("dns"), tapRuntimeHooks{ApplicationIPSelectors: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
				c.Interfaces = nil
				c.OfflineFiles = []string{input}
				if tc.passes != 0 {
					c.OfflinePasses = &tc.passes
				}
				c.Snaplen = 0
				c.BatchSize = 100
				c.BatchTimeout = time.Hour
				c.BufferSize = 16
				c.BatchBuffer = 1
				if tc.quota {
					c.ForwardingPayloadBytes = 0
					for _, frame := range originals {
						c.ForwardingPayloadBytes = max(c.ForwardingPayloadBytes, uint64(len(frame)))
					}
				}
			}})
			require.NoError(t, err)
			effective := tapDNSConfig{Ports: []uint16{15353}, UDPOnly: tc.udpOnly, Domains: []string{"selected.test"}, Native: dnscapture.PacketProcessorConfig{MaxBytes: eventconfig.DefaultReassemblyRetainedBytes, MaxSessions: 100000, Ports: []uint16{15353}, UDPOnly: tc.udpOnly, MaxAge: 30 * time.Second}}
			runtime.capturePass = tapDNSProtocolPassFactory(runtime.localSource, runtime.appFilter, effective)
			var nativeOwner *dnscapture.PacketProcessor
			var transitionErr error
			if tc.withdraw || tc.quota {
				runtime.capturePass = func(ctx context.Context) (tapCapturePass, error) {
					cfg := effective.Native
					cfg.ObservationClock = observationclock.NewReplay()
					provider := hunter.NewDNSPacketSelectionProvider(runtime.appFilter, effective.Domains, nil, func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
						err := runtime.localSource.PublishRetainedPacket(info, metadata, validate, release)
						if errors.Is(err, source.ErrRetainedSelectionRejected) {
							return errors.Join(err, dnscapture.ErrPacketSelectionRejected)
						}
						return err
					}, runtime.localSource.RecordNativeAnalysisLoss)
					owner, err := dnscapture.NewPacketProcessor(ctx, provider, cfg)
					if err != nil {
						return tapCapturePass{}, err
					}
					nativeOwner = owner
					wrapped := tapDNSBoundaryOwner{PacketProcessor: owner, after: func(info capture.PacketInfo) {
						if tc.withdraw && info.SourceSequence == 1 {
							transitionErr = runtime.appFilter.UpdateFiltersChecked(nil)
							if tc.readd {
								transitionErr = errors.Join(transitionErr, runtime.appFilter.UpdateFiltersChecked([]*management.Filter{{Id: "remote", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "selected.test", Enabled: true}}))
							}
						}
					}}
					if err := runtime.localSource.SetReportingNativePacketProcessor(wrapped); err != nil {
						owner.Close()
						return tapCapturePass{}, err
					}
					return tapCapturePass{Close: func() error { owner.Close(); return nil }}, nil
				}
			}
			t.Cleanup(runtime.appFilter.Close)
			t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = runtime.runWithContext(ctx, "native DNS test", config)
			if tc.quota {
				require.Error(t, err)
				require.True(t, errors.Is(err, source.ErrFinitePayloadCoexistence) || errors.Is(err, payloadbudget.ErrTooLarge), "must refuse configured payload custody: %v", err)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, ctx.Err())
			require.NoError(t, transitionErr)
			if nativeOwner != nil {
				stats := nativeOwner.Stats()
				require.EqualValues(t, len(originals), stats.ProcessedPackets)
				if tc.quota {
					require.Zero(t, stats.ForwardedPackets, "refused source admission cannot count as native forwarding")
					require.EqualValues(t, len(chunks), stats.LostPackets, "each selected original refused custody is lost once")
					sourceStats := runtime.localSource.Stats()
					require.Zero(t, sourceStats.PacketsForwarded)
					require.Equal(t, &stats.LostPackets, runtime.processor.SynthesizeVirtualHunter().Stats.NativeAnalysisLostOriginalRecords)
					require.Equal(t, stats.LostPackets, sourceStats.PacketsDropped, "native loss reporting must not duplicate source drops")
				}
				require.Zero(t, stats.RetainedBytes)
				require.Zero(t, stats.RetainedPackets)
				require.Zero(t, stats.ActiveSessions)
			}
			got, gotTimes := tapNativeTLSOutput(t, output)
			if tc.want {
				start := 1
				if tc.udp {
					start = 0
				}
				expected, expectedTimes := originals[start:], timestamps[start:]
				if tc.passes == 2 {
					expected = append(append([][]byte(nil), expected...), expected...)
					expectedTimes = append(append([]time.Time(nil), expectedTimes...), expectedTimes...)
				}
				require.Equal(t, expected, got)
				for i, at := range expectedTimes {
					require.True(t, at.Equal(gotTimes[i]), "physical capture time must survive")
				}
			} else {
				require.Empty(t, got)
			}
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Allocations)
			require.False(t, runtime.localSource.IsStarted())
		})
	}
}

type tapDNSBoundaryOwner struct {
	*dnscapture.PacketProcessor
	after func(capture.PacketInfo)
}

func (p tapDNSBoundaryOwner) ProcessPacket(info capture.PacketInfo) bool {
	result := p.PacketProcessor.ProcessPacket(info)
	p.after(info)
	return result
}

func TestTapNativeDNSCompletedTCPHasOneCanonicalNotice(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		enrichment, canonical bool
	}{
		{name: "enabled", enrichment: true, canonical: true},
		{name: "detection disabled"},
		{name: "canonical notices explicitly disabled", enrichment: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			frame := tapNativeDNSFrame(t, "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.tunnel.example")
			originals, timestamps := tapNativeDNSInput(t, input, false, frame[:3], frame[3:])
			policy := eventconfig.Default()
			dnsPolicy := policy.EffectiveDNS()
			dnsPolicy.Ports = []uint16{15353}
			dnsPolicy.DetectTunneling, dnsPolicy.Threshold, dnsPolicy.Debounce = tc.canonical, 0.01, time.Minute
			policy.DNS = &dnsPolicy
			config := processor.Config{ProcessorID: "native-dns-notice", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, EventAnalysis: &policy, EventQueueSize: 32, GracefulShutdownTimeout: time.Second}
			runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("dns"), tapRuntimeHooks{ApplicationIPSelectors: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
				c.Interfaces, c.OfflineFiles = nil, []string{input}
				c.Snaplen, c.BatchSize, c.BufferSize, c.BatchBuffer = 0, 100, 16, 1
				c.BatchTimeout = time.Hour
			}})
			require.NoError(t, err)
			effective := tapDNSConfig{Ports: []uint16{15353}, DetectTunneling: tc.enrichment, Domains: []string{"*.tunnel.example"}, Analysis: &policy, Native: dnscapture.PacketProcessorConfig{MaxBytes: eventconfig.DefaultReassemblyRetainedBytes, MaxSessions: 100000, Ports: []uint16{15353}, MaxAge: 30 * time.Second}}
			runtime.capturePass = tapDNSProtocolPassFactory(runtime.localSource, runtime.appFilter, effective)
			sink := &dnsNoticeTapSink{notices: make(chan events.NoticeEvent, 4)}
			require.NoError(t, runtime.processor.RegisterEventSink(sink, events.KindNotice))
			t.Cleanup(runtime.appFilter.Close)
			t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "native DNS notice test", config))
			require.NoError(t, ctx.Err())
			got, _ := tapNativeTLSOutput(t, output)
			require.Equal(t, originals[1:], got, "the notice path consumes the same truthful split originals")
			if tc.canonical {
				require.Len(t, sink.notices, 1)
				notice := <-sink.notices
				require.True(t, events.HasValidDeliveryIdentity(notice.Envelope()))
				require.Equal(t, "native-dns-notice", notice.DetectorNodeID)
				require.Equal(t, "native-dns-notice-local", notice.Envelope().Provenance.CaptureSource)
				require.Equal(t, "tunnel.example", notice.DNS.Domain)
				require.True(t, timestamps[len(timestamps)-1].Equal(notice.Envelope().Timestamp))
				require.EqualValues(t, 1, runtime.processor.GetNoticeStats().Emitted)
			} else {
				require.Empty(t, sink.notices)
				require.Zero(t, runtime.processor.GetNoticeStats().Emitted)
			}
			require.Zero(t, runtime.processor.GetNoticeStats().Commands.Completed)
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
		})
	}
}
