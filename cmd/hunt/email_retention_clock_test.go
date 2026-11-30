//go:build hunter || all

package hunt

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestEmailPassExpiresNativeMailOnHunterLiveClock(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		port     uint16
	}{
		{"smtp", 25}, {"pop3", 110}, {"imap", 143}, {"all", 143},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			base := time.Now()
			var advance atomic.Int64
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			activation := make(chan struct{})
			release := make(chan struct{})
			missing := filepath.Join(t.TempDir(), "missing.pcap")
			h, err := hunter.New(hunter.Config{HunterID: "mail-clock", ProcessorAddr: "127.0.0.1:1", LiveObservationNow: func() time.Time { return base.Add(time.Duration(advance.Load())) }, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				// Selection is initialized before the native capture source opens.
				close(activation)
				select {
				case <-release:
				case <-ctx.Done():
				}
				return []pcaptypes.PcapInterface{pcaptypes.CreateOfflinePathInterface(missing)}
			}})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, h.Close()) })
			factory := hunterEmailProtocolPassFactory(hunterEmailConfig{Protocol: tc.protocol, Ports: []uint16{tc.port}, NativePorts: email.NativeMailProtocols{SMTP: []uint16{25}, POP3: []uint16{110}, IMAP: []uint16{143}}})
			var pass hunter.CaptureProtocolPass
			require.NoError(t, h.ConfigureCaptureProtocolPass(ctx, func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
				var err error
				pass, err = factory(ctx, h)
				return pass, err
			}))
			done := make(chan error, 1)
			go func() { done <- h.Start(ctx) }()
			select {
			case <-activation:
			case err := <-done:
				t.Fatalf("capture failed before activation: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("capture did not reach activation")
			}
			defer func() {
				close(release)
				select {
				case err := <-done:
					require.ErrorContains(t, err, "open interface")
				case <-time.After(5 * time.Second):
					t.Error("source open failure did not join")
				}
			}()
			proc := pass.Processor.(*email.EmailPacketProcessor)
			first := configuredVoIPPacket(t, true, tc.port)
			physical := time.Unix(10000, 0)
			first.Metadata().Timestamp = physical
			scope, err := observationscope.New(observationscope.Facts{NodeID: "mail-clock", CaptureEpoch: "test", InterfaceName: "test"})
			require.NoError(t, err)
			proc.ProcessPacket(capture.PacketInfo{ObservationScope: scope, Packet: first, Interface: "test", LinkType: layers.LinkTypeRaw})
			require.EqualValues(t, 1, proc.GetBufferStats().ActiveBuffers)
			// Unrelated UDP records trigger maintenance without refreshing the mail flow.
			later := configuredVoIPPacket(t, false, tc.port)
			later.Metadata().Timestamp = physical.Add(-time.Hour)
			wake := capture.PacketInfo{Packet: later, Interface: "test", LinkType: layers.LinkTypeRaw}
			timeout := email.DefaultMailBufferConfig().IdleTimeout
			advance.Store(int64(timeout - time.Nanosecond))
			proc.ProcessPacket(wake)
			require.Zero(t, proc.GetBufferStats().ExpiredSessions)
			advance.Store(int64(timeout))
			proc.ProcessPacket(wake)
			require.EqualValues(t, 1, proc.GetBufferStats().ExpiredSessions)
			require.Equal(t, physical, first.Metadata().Timestamp)
			require.Equal(t, physical.Add(-time.Hour), later.Metadata().Timestamp)
		})
	}
}
