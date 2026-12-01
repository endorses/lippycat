//go:build tap || all

package tap

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	tlscapture "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapNativeTLSHello(name string) []byte {
	sni := binary.BigEndian.AppendUint16(nil, uint16(len(name)+3))
	sni = append(sni, 0)
	sni = binary.BigEndian.AppendUint16(sni, uint16(len(name)))
	sni = append(sni, name...)
	extension := []byte{0, 0}
	extension = binary.BigEndian.AppendUint16(extension, uint16(len(sni)))
	extension = append(extension, sni...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0, 2, 0x13, 1, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extension)))
	body = append(body, extension...)
	message := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(message))), message...)
}
func tapNativeTLSSettings(t *testing.T, policy string) {
	t.Helper()
	previous := *viper.GetViper()
	viper.Reset()
	settings := previous.AllSettings()
	if tapSettings, ok := settings["tap"].(map[string]any); ok {
		delete(tapSettings, "offline")
	}
	for key, value := range settings {
		viper.SetDefault(key, value)
	}
	viper.Set("tap.no_filter_policy", policy)
	t.Cleanup(func() { *viper.GetViper() = previous })
	flag := TapCmd.PersistentFlags().Lookup("no-filter-policy")
	prior, changed := flag.Value.String(), flag.Changed
	require.NoError(t, flag.Value.Set(policy))
	flag.Changed = true
	t.Cleanup(func() { require.NoError(t, flag.Value.Set(prior)); flag.Changed = changed })
}
func tapNativeTLSInput(t *testing.T, path string, chunks ...[]byte) ([][]byte, []time.Time) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	var frames [][]byte
	var times []time.Time
	sequence := uint32(1000)
	for i, payload := range append([][]byte{nil}, chunks...) {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: 42000, DstPort: 18443, Seq: sequence, SYN: i == 0, ACK: i != 0, Window: 65535}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(payload)))
		frame := append([]byte(nil), buffer.Bytes()...)
		at := time.Unix(100+int64(i), 123456)
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame))
		frames = append(frames, frame)
		times = append(times, at)
		sequence += uint32(len(payload))
		if i == 0 {
			sequence++
		}
	}
	require.NoError(t, file.Close())
	return frames, times
}
func tapNativeTLSOutput(t *testing.T, path string) ([][]byte, []time.Time) {
	t.Helper()
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	if errors.Is(err, io.EOF) {
		return nil, nil // The configured writer emits its header on first admission.
	}
	require.NoError(t, err)
	var frames [][]byte
	var times []time.Time
	for {
		frame, ci, err := reader.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		frames = append(frames, append([]byte(nil), frame...))
		times = append(times, ci.Timestamp)
	}
	return frames, times
}

func TestTapNativeTLSLocalSNIConjoinsOrdinarySelection(t *testing.T) {
	for _, tc := range []struct {
		name, policy, remote, kind, hello string
		coalesced, incomplete, want       bool
		passes                            uint32
		withdraw, readd, quota            bool
	}{
		{name: "no filters allow", policy: "allow", hello: "selected.test", want: true},
		{name: "repeated file passes", policy: "allow", hello: "selected.test", want: true, passes: 2},
		{name: "withdraw after captured prefix", policy: "deny", remote: "selected.test", kind: "sni", hello: "selected.test", withdraw: true},
		{name: "remove and readd after captured prefix", policy: "deny", remote: "selected.test", kind: "sni", hello: "selected.test", withdraw: true, readd: true},
		{name: "selected originals exceed forwarding allowance", policy: "allow", hello: "selected.test", quota: true},
		{name: "no filters deny", policy: "deny", hello: "selected.test"},
		{name: "local miss with no filters allow", policy: "allow", hello: "blocked.test"},
		{name: "remote IP with local match", policy: "deny", remote: "192.0.2.1", kind: "ip", hello: "selected.test", want: true},
		{name: "remote IP cannot bypass local miss", policy: "deny", remote: "192.0.2.1", kind: "ip", hello: "blocked.test"},
		{name: "remote SNI and local match", policy: "deny", remote: "selected.test", kind: "sni", hello: "selected.test", want: true},
		{name: "local match cannot bypass remote miss", policy: "deny", remote: "other.test", kind: "sni", hello: "selected.test"},
		{name: "coalesced local miss", policy: "allow", hello: "selected.test", coalesced: true},
		{name: "incomplete local owner with remote IP", policy: "deny", remote: "192.0.2.1", kind: "ip", hello: "selected.test", incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, tc.policy)
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			hello := tapNativeTLSHello(tc.hello)
			if tc.coalesced {
				hello = append(hello, tapNativeTLSHello("blocked.test")...)
			}
			chunks := [][]byte{hello[:7], hello[7:]}
			if tc.coalesced {
				chunks = [][]byte{hello} // Both owners share one indivisible original.
			}
			if tc.incomplete {
				chunks = chunks[:1]
			}
			original, timestamps := tapNativeTLSInput(t, input, chunks...)
			filterFile := filepath.Join(dir, "managed", "filters.yaml")
			require.NoError(t, os.Mkdir(filepath.Dir(filterFile), 0700))
			if tc.remote != "" {
				kind := management.FilterType_FILTER_TLS_SNI
				if tc.kind == "ip" {
					kind = management.FilterType_FILTER_IP_ADDRESS
				}
				require.NoError(t, filtering.WriteFile(filterFile, map[string]*management.Filter{"remote": {Id: "remote", Type: kind, Pattern: tc.remote, Enabled: true}}))
			}
			config := processor.Config{ProcessorID: "native-tls-tap", ListenAddr: "127.0.0.1:0", FilterFile: filterFile, WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("tls"), tapRuntimeHooks{ApplicationIPSelectors: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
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
					// Every raw input fits; independent retained output plus its
					// encoded metadata cannot coexist with the current raw holder.
					c.ForwardingPayloadBytes = 0
					for _, frame := range original {
						c.ForwardingPayloadBytes = max(c.ForwardingPayloadBytes, uint64(len(frame)))
					}
				}
			}})
			require.NoError(t, err)
			effective := tapTLSConfig{Ports: []int{18443}, Selectors: tlscapture.ContentFilterConfig{SNIPatterns: []string{"selected.test"}}, Native: tlscapture.PacketProcessorConfig{MaxBytes: eventconfig.DefaultReassemblyRetainedBytes, MaxSessions: eventanalysis.DefaultMaxConnections, MaxAge: eventanalysis.DefaultConnectionIdleTimeout, MaxApplicationBytes: eventanalysis.MaxReassembledApplicationBytes, Ports: []uint16{18443}}}
			runtime.capturePass = tapTLSProtocolPassFactory(runtime.localSource, runtime.appFilter, effective)
			var nativeOwner *tlscapture.PacketProcessor
			var transitionErr error
			if tc.withdraw || tc.quota {
				runtime.capturePass = func(ctx context.Context) (tapCapturePass, error) {
					cfg := effective.Native
					cfg.ObservationClock = observationclock.NewReplay()
					provider := hunter.NewTLSPacketSelectionProvider(runtime.appFilter, tlscapture.NewContentFilter(effective.Selectors), func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
						err := runtime.localSource.PublishRetainedPacket(info, metadata, validate, release)
						if errors.Is(err, source.ErrRetainedSelectionRejected) {
							return errors.Join(err, tlscapture.ErrPacketSelectionRejected)
						}
						return err
					}, runtime.localSource.RecordNativeAnalysisLoss)
					owner, err := tlscapture.NewPacketProcessor(ctx, provider, cfg)
					if err != nil {
						return tapCapturePass{}, err
					}
					nativeOwner = owner
					wrapped := tapTLSBoundaryOwner{PacketProcessor: owner, after: func(info capture.PacketInfo) {
						if tc.withdraw && info.SourceSequence == 1 {
							transitionErr = runtime.appFilter.UpdateFiltersChecked(nil)
							if tc.readd {
								transitionErr = errors.Join(transitionErr, runtime.appFilter.UpdateFiltersChecked([]*management.Filter{{Id: "remote", Type: management.FilterType_FILTER_TLS_SNI, Pattern: "selected.test", Enabled: true}}))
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
			err = runtime.runWithContext(ctx, "native TLS test", config)
			if tc.quota {
				require.Error(t, err)
				require.True(t, errors.Is(err, source.ErrFinitePayloadCoexistence) || errors.Is(err, payloadbudget.ErrTooLarge), "must refuse configured payload custody: %v", err)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, ctx.Err())
			require.NoError(t, transitionErr)
			if nativeOwner != nil {
				ownerStats := nativeOwner.Stats()
				require.EqualValues(t, len(original), ownerStats.ProcessedPackets, "both split originals must reach native capture")
				if tc.quota {
					require.Zero(t, ownerStats.ForwardedPackets, "refused source admission cannot count as native forwarding")
					require.EqualValues(t, len(chunks), ownerStats.LostPackets, "each selected original refused custody is lost once")
					sourceStats := runtime.localSource.Stats()
					require.Zero(t, sourceStats.PacketsForwarded)
					require.Equal(t, &ownerStats.LostPackets, runtime.processor.SynthesizeVirtualHunter().Stats.NativeAnalysisLostOriginalRecords)
					require.Equal(t, ownerStats.LostPackets, sourceStats.PacketsDropped, "native loss reporting must not duplicate source drops")
				}
				require.Zero(t, ownerStats.RetainedBytes)
				require.Zero(t, ownerStats.RetainedPackets)
				require.Zero(t, ownerStats.ActiveSessions)
			}
			got, gotTimes := tapNativeTLSOutput(t, output)
			if tc.want {
				wantFrames, wantTimes := original[1:], timestamps[1:]
				if tc.passes == 2 {
					wantFrames = append(append([][]byte(nil), wantFrames...), wantFrames...)
					wantTimes = append(append([]time.Time(nil), wantTimes...), wantTimes...)
				}
				require.Equal(t, wantFrames, got)
				for i, at := range wantTimes {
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

type tapTLSBoundaryOwner struct {
	*tlscapture.PacketProcessor
	after func(capture.PacketInfo)
}

func (p tapTLSBoundaryOwner) ProcessPacket(info capture.PacketInfo) bool {
	result := p.PacketProcessor.ProcessPacket(info)
	p.after(info)
	return result
}
