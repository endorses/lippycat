//go:build tap || all

package tap

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/email"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapNativeLivePartialRecordsExpireOnSourceClock(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	viper.Set("processor.detection_workers", 1)
	const port = 18443
	for _, tc := range []struct {
		mode    string
		partial string
		factory func(*source.LocalSource, *hunter.ApplicationFilter) tapCapturePassFactory
	}{
		{"dns", "\x00\x20\x11", func(s *source.LocalSource, af *hunter.ApplicationFilter) tapCapturePassFactory {
			return tapDNSProtocolPassFactory(s, af, tapDNSConfig{Native: dns.PacketProcessorConfig{Ports: []uint16{port}, MaxBytes: 64 << 20, MaxSessions: 16, MaxAge: time.Minute}})
		}},
		{"tls", "\x16\x03\x03", func(s *source.LocalSource, af *hunter.ApplicationFilter) tapCapturePassFactory {
			return tapTLSProtocolPassFactory(s, af, tapTLSConfig{Native: tls.PacketProcessorConfig{Ports: []uint16{port}, MaxBytes: 64 << 20, MaxSessions: 16, MaxApplicationBytes: 65536, MaxAge: time.Minute}})
		}},
		{"http", "GET / HTTP/1.1\r\nHost: selected.", func(s *source.LocalSource, af *hunter.ApplicationFilter) tapCapturePassFactory {
			return tapHTTPProtocolPassFactory(s, af, tapNativeHTTPConfig(port, httpcapture.ContentFilterConfig{HostPatterns: []string{"selected.test"}}), 64)
		}},
		{"email", "MAIL FROM:<unfinished", func(s *source.LocalSource, af *hunter.ApplicationFilter) tapCapturePassFactory {
			return tapEmailProtocolPassFactory(s, af, tapNativeEmailConfig("smtp", port, email.ContentFilterConfig{}), 64)
		}},
	} {
		for _, age := range []time.Duration{0, time.Hour} {
			t.Run(tc.mode+"/"+age.String(), func(t *testing.T) {
				af, err := hunter.NewApplicationFilter(nil)
				require.NoError(t, err)
				t.Cleanup(af.Close)
				if tc.mode == "http" {
					require.NoError(t, af.SetHTTPSelectionEnabled(true))
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "selected.test", Enabled: true}}))
				}
				reader, writer, err := os.Pipe()
				require.NoError(t, err)
				closeWriter := sync.OnceValue(writer.Close)
				t.Cleanup(func() {
					require.NoError(t, closeWriter())
					// mixedTapInterface opens its own descriptor via /dev/fd.
					require.NoError(t, reader.Close())
				})
				frames := pcapgo.NewWriterNanos(writer)
				require.NoError(t, frames.WriteFileHeader(65535, layers.LinkTypeEthernet))
				cfg := source.DefaultLocalSourceConfig()
				cfg.ProcessorID = "tap"
				cfg.Interfaces = []string{"capture0"}
				cfg.ProtocolMode = tc.mode
				cfg.BufferSize = 32
				cfg.BatchSize = 1
				cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{&mixedTapInterface{reader: reader}} }
				s := source.NewLocalSource(cfg)
				t.Cleanup(s.Stop)
				var elapsed atomic.Int64
				base := time.Now()
				require.NoError(t, s.SetObservationClock(observationclock.NewLive(func() time.Time { return base.Add(time.Duration(elapsed.Load())) })))
				pass, err := tc.factory(s, af)(t.Context())
				require.NoError(t, err)
				defer func() { require.NoError(t, pass.Close()) }()
				// The serial worker checks demand immediately before native analysis.
				// Move the source clock after the prefix and sample it before the marker.
				var count int
				snapshots := make(chan uint64, 2)
				s.SetPacketDemand(func() bool {
					count++
					switch count {
					case 3:
						snapshots <- s.Stats().PacketsDropped
						elapsed.Store(int64(age))
					case 4:
						snapshots <- s.Stats().PacketsDropped
						return false // Synchronization record does not enter native analysis.
					}
					return true
				})
				tail := "x"
				if tc.mode == "http" {
					tail = "test\r\n\r\n"
				}
				records, _ := tapNativeHTTPInput(t, filepath.Join(t.TempDir(), "records.pcap"), port, []tapHTTPTestPart{{payload: tc.partial}, {payload: tail}, {payload: "y"}})
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan error, 1)
				go func() { defer close(done); done <- s.Start(ctx) }()
				defer func() {
					cancel()
					if err := closeWriter(); err != nil {
						t.Errorf("close capture writer: %v", err)
					}
					select {
					case err := <-done:
						require.NoError(t, err)
					case <-time.After(5 * time.Second):
						t.Error("live source did not join")
					}
				}()
				for i, record := range records {
					require.NoError(t, frames.WritePacket(gopacket.CaptureInfo{Timestamp: base.Add(-time.Duration(i) * time.Hour), Length: len(record), CaptureLength: len(record)}, record))
				}
				sample := func() uint64 {
					select {
					case n := <-snapshots:
						return n
					case err := <-done:
						t.Fatalf("capture stopped: %v", err)
					case <-time.After(5 * time.Second):
						t.Fatal("capture progress timed out")
					}
					return 0
				}
				require.Zero(t, sample())
				drops := sample()
				if tc.mode == "http" {
					require.NoError(t, pass.Close())
					if age == 0 {
						require.Positive(t, s.Stats().PacketsForwarded)
					} else {
						require.Zero(t, s.Stats().PacketsForwarded)
					}
				} else if age == 0 {
					require.Zero(t, drops)
				} else {
					require.Positive(t, drops)
				}
			})
		}
	}
}

func TestTapVoIPLiveSplitInviteExpiresAtSourceDeadline(t *testing.T) {
	idle := pipeline.DefaultReassemblyConfig().IdleTimeout
	for _, age := range []time.Duration{idle - time.Nanosecond, idle} {
		t.Run(age.String(), func(t *testing.T) {
			s := source.NewLocalSource(source.DefaultLocalSourceConfig())
			t.Cleanup(s.Stop)
			var elapsed atomic.Int64
			base := time.Now()
			require.NoError(t, s.SetObservationClock(observationclock.NewLive(func() time.Time { return base.Add(time.Duration(elapsed.Load())) })))
			config := voipprocessor.DefaultConfig()
			config.ApplicationFilter = tapAdmissionFilter{}
			config.ObservationClock = s.ProtocolObservationClock()
			routing, err := newTapVoIPRouting(config, *voip.DefaultConfig(), 1, nil, time.Second, []string{"port0"})
			require.NoError(t, err)
			defer routing.Close()
			routing.Start(t.Context())
			message := []byte("INVITE sip:b@example.invalid SIP/2.0\r\nFrom: <sip:a@example.invalid>;tag=a\r\nTo: <sip:b@example.invalid>\r\nCall-ID: split-invite\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
			cut := bytes.Index(message, []byte("Call-ID:")) + len("Call-")
			require.True(t, routing.AssemblePacket(tapTCPPacket(t, "port0", 100, message[:cut], base.Add(time.Hour))))
			elapsed.Store(int64(age))
			require.True(t, routing.AssemblePacket(tapTCPPacket(t, "port0", 100+uint32(cut), message[cut:], base.Add(-time.Hour))))
			require.NoError(t, routing.FinishCapture(t.Context()))
			if age == idle {
				require.Empty(t, routing.injection)
				return
			}
			require.Len(t, routing.injection, 1)
			pkt := <-routing.injection
			require.Equal(t, "split-invite", pkt.Metadata.GetSip().GetCallId())
			if pkt.ReleaseSIPResult != nil {
				pkt.ReleaseSIPResult()
			}
		})
	}
}

func TestTapNativeReplayClocksStayBehindQueuedRecords(t *testing.T) {
	s := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"input.pcap"}})
	t.Cleanup(s.Stop)
	first, second := tapNativeProtocolClock(s), tapNativeProtocolClock(s)
	high := time.Unix(500, 0)
	s.ObservationClock().Advance(high)
	require.False(t, first.Known())
	first.Advance(high.Add(-time.Hour))
	require.False(t, second.Known())
	require.Equal(t, high.Add(-time.Hour), first.Now())
	require.Equal(t, high, s.ObservationClock().Now())
}
