//go:build all && linux

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The PCAP reader is the real libpcap handle used by capture. A pipe with a
// complete header/record but an open writer makes its next ReadPacketData wait
// in pcap_next_ex; neither the reader nor the default hunter run is replaced.
func TestConfiguredShutdownRetainsStoreThroughBlockedCaptureRead(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "read finishes before drain", true: "read finishes after total"}[late], func(t *testing.T) {
			f := newFiniteHunterFixture(t, false, false, nil)
			require.NoError(t, f.hunter.Close())
			path := filepath.Join(t.TempDir(), "capture.pipe")
			require.NoError(t, unix.Mkfifo(path, 0600))
			writer, err := os.OpenFile(path, os.O_RDWR, 0)
			require.NoError(t, err)
			closeWriter := sync.OnceFunc(func() { require.NoError(t, writer.Close()) })
			defer closeWriter()
			pcapWriter := pcapgo.NewWriterNanos(writer)
			require.NoError(t, pcapWriter.WriteFileHeader(65535, offlineRawPacket(t, 1).LinkType))
			f.config.OfflineFiles = nil
			f.config.BatchSize = 1
			var openPipe atomic.Bool
			emptySource := emptyPathCaptureInterfaces(t)
			f.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
				if !openPipe.Load() {
					return emptySource()
				}
				return []pcaptypes.PcapInterface{&lifecycleCaptureInterface{path: path, offline: true}}
			}
			clock := manualclock.New()
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			prepared := make(chan *Hunter, 1)
			cleaned := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				result <- runConfigured(request, f.config, Preparation{Setup: func(_, _ context.Context, h *Hunter) (func() error, error) {
					f.hunter = h
					prepared <- h
					return func() error { close(cleaned); return nil }, nil
				}}, clock)
			}()
			var h *Hunter
			select {
			case h = <-prepared:
			case <-time.After(5 * time.Second):
				t.Fatal("configured owner not prepared")
			}
			t.Cleanup(func() { cancel(); closeWriter(); shutdownTestWait(t, h.RunDone()) })
			ready, readyCancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer readyCancel()
			require.Eventually(t, func() bool { return f.registrations.Load() == 1 }, 5*time.Second, time.Millisecond, "actual connection owner must publish registration")
			_, err = h.connectionManager.WaitAcceptedMode(ready)
			require.NoError(t, err)
			// Initial policy installation legitimately joins the prepolicy source.
			// Activate the real blocking input only after that authenticated owner
			// is ready, using the same public capture replacement path.
			openPipe.Store(true)
			require.NoError(t, h.captureManager.Restart(h.filterManager.GetFilters()))
			original := offlineRawPacket(t, 42)
			require.NoError(t, pcapWriter.WritePacket(original.Packet.Metadata().CaptureInfo, original.Packet.Data()))
			require.Eventually(t, func() bool {
				status := h.packetSpool.Status()
				return status.LastSequence == 1 && status.AckedSequence == 1
			}, 5*time.Second, time.Millisecond, "actual record must be committed and receipted before stop")
			require.Eventually(t, func() bool {
				stacks := make([]byte, 2<<20)
				n := runtime.Stack(stacks, true)
				for _, stack := range strings.Split(string(stacks[:n]), "\n\n") {
					if strings.Contains(stack, "_Cfunc_pcap_next_ex") && strings.Contains(stack, "(*Handle).ReadPacketData") && strings.Contains(stack, "capture.boundedSourceReader.NextPacket") {
						return true
					}
				}
				return false
			}, 5*time.Second, time.Millisecond, "actual capture must be parked inside libpcap ReadPacketData")
			before := h.packetSpool.Status()
			epoch := h.captureManager.ActiveCaptureEpoch()
			require.NotEmpty(t, epoch)
			spoolConfig, err := f.config.Packets.SpoolConfig("edge")
			require.NoError(t, err)
			cancel()
			shutdownTestWait(t, h.shutdown.Load().coordinator.StopRequested())
			shutdownTestTimers(t, clock)
			clock.Advance(5*time.Second - time.Nanosecond)
			require.NoError(t, h.ctx.Err())
			require.ErrorIs(t, h.Close(), ErrHunterRunning)
			configuredStoreLocked(t, spoolConfig)
			if late {
				clock.Advance(time.Nanosecond)
				shutdownTestWait(t, h.ctx.Done())
				clock.Advance(5 * time.Second)
				configuredDeadlineResult(t, result)
				configuredStoreLocked(t, spoolConfig)
				select {
				case <-h.RunDone():
					t.Fatal("deadline claimed a blocked capture owner had joined")
				case <-cleaned:
					t.Fatal("deadline released setup under a blocked capture owner")
				default:
				}
				lateRecord := offlineRawPacket(t, 43)
				require.NoError(t, pcapWriter.WritePacket(lateRecord.Packet.Metadata().CaptureInfo, lateRecord.Packet.Data()))
				closeWriter()
			} else {
				closeWriter()
				require.NoError(t, finiteHunterResult(t, result))
				require.False(t, h.shutdown.Load().coordinator.DrainExpired())
			}
			shutdownTestWait(t, h.RunDone())
			shutdownTestWait(t, cleaned)
			require.NoError(t, h.Close())
			require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
			require.EqualValues(t, 1, f.registrations.Load())
			spool, err := packetspool.Open(spoolConfig)
			require.NoError(t, err)
			defer func() { require.NoError(t, spool.Close()) }()
			after := spool.Status()
			require.Equal(t, before.Identity, after.Identity)
			require.Equal(t, before.LastSequence, after.LastSequence)
			require.Equal(t, before.AckedSequence, after.AckedSequence)
			require.Zero(t, after.PendingRecords)
			clock.Advance(time.Hour)
			require.Equal(t, after, spool.Status(), "joined capture cannot mutate released/reopened custody")
		})
	}
}
