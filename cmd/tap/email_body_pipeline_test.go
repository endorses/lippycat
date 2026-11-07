//go:build tap || all

package tap

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

type bodyTapSink struct {
	mu        sync.Mutex
	files     []events.FileMetadataEvent
	completed int
}

func (s *bodyTapSink) HandleEvent(_ context.Context, event events.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch e := event.(type) {
	case events.FileMetadataEvent:
		s.files = append(s.files, e)
	case events.SMTPEvent:
		if e.Subject == "captured approval" {
			s.completed++
		}
	}
	return nil
}
func (*bodyTapSink) Flush(context.Context) error { return nil }
func (*bodyTapSink) Close(context.Context) error { return nil }

func TestTapSMTPBodyOptInAndBoundThroughActualFiniteRuntime(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	flag := TapCmd.PersistentFlags().Lookup("no-filter-policy")
	oldValue, oldChanged := flag.Value.String(), flag.Changed
	require.NoError(t, TapCmd.PersistentFlags().Set("no-filter-policy", "allow"))
	t.Cleanup(func() { require.NoError(t, flag.Value.Set(oldValue)); flag.Changed = oldChanged })

	for _, tc := range []struct {
		name             string
		capture          bool
		limit, wantFiles int
	}{
		{"default-off", false, 65536, 0}, {"opt-in", true, 65536, 1}, {"bounded", true, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			viper.Reset()
			viper.SetDefault("tap.forward_mode", "packets")
			viper.SetDefault("tap.events.delivery_profile", "memory_only")
			viper.SetDefault("tap.events.spool.exhaustion_policy", "drop_oldest")
			viper.SetDefault("tap.events.ingress.profile", "memory_only")
			viper.SetDefault("tap.events.ingress.max_batch_bytes", protoadapter.MaxEncodedBatchBytes)
			viper.Set("tap.email.protocol", "smtp")
			viper.Set("tap.email.capture_body", tc.capture)
			viper.Set("tap.email.max_body_size", tc.limit)
			viper.Set("tap.no_filter_policy", "allow")
			packets, err := eventfixture.SMTPExchange("354 continue\r\n", time.Now())
			require.NoError(t, err)
			path := filepath.Join(t.TempDir(), "mail.pcap")
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for _, packet := range packets {
				require.NoError(t, writer.WritePacket(packet.Packet.Metadata().CaptureInfo, packet.Packet.Data()))
			}
			require.NoError(t, file.Close())
			viper.Set("tap.offline.files", []string{path})
			policy := eventconfig.Default()
			runtime, err := newTapRuntime(processor.Config{ProcessorID: "tap-body", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml"), EventAnalysis: &policy, EventQueueSize: 64, GracefulShutdownTimeout: time.Second, LogConfig: &processor.StructuredLogConfig{FileMaxSize: 1 << 20}}, "", protocolcatalog.MustLookup("email"), tapRuntimeHooks{})
			require.NoError(t, err)
			t.Cleanup(runtime.appFilter.Close)
			t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
			sink := &bodyTapSink{}
			require.NoError(t, runtime.processor.RegisterEventSink(sink, events.KindSMTP, events.KindFileMetadata))
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "mail body fixture", processor.Config{}))
			require.NoError(t, ctx.Err())
			sink.mu.Lock()
			defer sink.mu.Unlock()
			require.Equal(t, 1, sink.completed)
			require.Len(t, sink.files, tc.wantFiles)
			if tc.wantFiles > 0 {
				require.Equal(t, "approved.txt", sink.files[0].Filename)
			}
		})
	}
}
