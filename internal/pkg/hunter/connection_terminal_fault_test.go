//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func terminalConnectionCapture(t *testing.T, records int) func() []pcaptypes.PcapInterface {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "source.pcap"))
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	if records > 0 {
		packet := mailForwardingPacket(t).Packet
		for range records {
			require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(packet.Data()), Length: len(packet.Data())}, packet.Data()))
		}
	}
	require.NoError(t, file.Close())
	return func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{pcaptypes.CreateOfflineInterface(file)}
	}
}

func TestHunterConnectionTerminalFailureStopsRawEventAndSharedStartup(t *testing.T) {
	for _, mode := range []string{"packets", "events"} {
		for _, shared := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/ordinary", true: "/shared-wait"}[shared], func(t *testing.T) {
				var opened atomic.Int32
				interfaces := terminalConnectionCapture(t, 0)
				config := Config{HunterID: "terminal-setup", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, ForwardMode: mode, NoFilterPolicy: "allow", EventDeliveryProfile: "memory_only", EventSpoolDir: t.TempDir(), CaptureInterfaces: func() []pcaptypes.PcapInterface {
					opened.Add(1)
					return interfaces()
				}}
				if shared {
					policy, _ := policyfixture.Config(t)
					policy.SigningKeyFile = ""
					config.FilterPolicy = policy
				}
				h, err := New(config)
				require.NoError(t, err)
				// Exercise the connection manager's defensive validation after the
				// public constructor has already accepted valid configuration.
				h.config.Failover.AttemptTimeout = -time.Nanosecond
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- h.Start(ctx) }()
				select {
				case err := <-done:
					require.ErrorContains(t, err, "failover durations must be positive")
					require.ErrorIs(t, err, h.terminalError())
					require.NoError(t, ctx.Err(), "terminal manager failure must stop a live caller's run")
					require.Equal(t, "terminal", h.connectionManager.Status().State)
					require.Contains(t, h.connectionManager.Status().Reason, "failover durations")
				case <-time.After(5 * time.Second):
					cancel()
					<-done
					t.Fatal("connection failure left hunter waiting for policy or accepted mode")
				}
				if shared {
					require.Zero(t, opened.Load(), "missing policy must not activate capture")
				} else {
					require.EqualValues(t, 1, opened.Load())
				}
				require.NoError(t, h.Close())
			})
		}
	}
}

func TestHunterConnectionTerminalFailureRetainsCaptureOwnerUntilCleanup(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	h, err := New(Config{HunterID: "terminal-cleanup", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, NoFilterPolicy: "allow"})
	require.NoError(t, err)
	attachment := &lifecycleAttachment{entered: make(chan struct{}), release: make(chan struct{}), cancel: func() {}}
	release := sync.OnceFunc(func() { close(attachment.release) })
	t.Cleanup(release)
	h.captureManager = huntercapture.New(huntercapture.Config{BufferSize: 8, FilterInstaller: lifecycleFilterInstaller{attachment}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{lifecycleOfflineCapture(file.Name(), attachment)}
	}}, t.Context())
	h.filterManager = filtering.New(h.config.HunterID, h.captureManager, h)
	h.config.Failover.AttemptTimeout = -time.Nanosecond
	done := make(chan error, 1)
	go func() { done <- h.Start(t.Context()) }()
	select {
	case <-attachment.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not enter cleanup")
	}
	require.Eventually(t, h.hasTerminalFault, 5*time.Second, time.Millisecond)
	first := h.terminalError()
	require.ErrorContains(t, first, "failover durations")
	require.ErrorIs(t, h.Close(), ErrHunterRunning)
	select {
	case err := <-done:
		t.Fatalf("terminal run returned before capture cleanup: %v", err)
	default:
	}
	release()
	select {
	case err := <-done:
		require.ErrorIs(t, err, first)
	case <-time.After(5 * time.Second):
		t.Fatal("hunter did not join released capture owner")
	}
	require.NoError(t, h.Close())
}
