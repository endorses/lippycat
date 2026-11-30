//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHunterLifecycleIsSingleRunAndCloseNeverTouchesActiveResources(t *testing.T) {
	h := &Hunter{}
	require.NoError(t, h.beginRun())
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterRunning)
	closed := false
	require.ErrorIs(t, h.closeWhenIdle(func() error { closed = true; return nil }), ErrHunterRunning)
	require.False(t, closed)
	h.finishRun()
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterAlreadyStarted)
	require.NoError(t, h.Close())
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterClosed)

	h = &Hunter{}
	require.NoError(t, h.Close())
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterClosed)
}

func TestHunterConcurrentCloseSharesOriginalFailure(t *testing.T) {
	h := &Hunter{}
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	want := errors.New("original close failure")
	closeResources := func() error {
		calls.Add(1)
		close(entered)
		<-release
		return want
	}
	results := make(chan error, 8)
	go func() { results <- h.closeWhenIdle(closeResources) }()
	<-entered
	require.ErrorIs(t, h.Start(context.Background()), ErrHunterClosed)
	for range 7 {
		go func() { results <- h.closeWhenIdle(closeResources) }()
	}
	close(release)
	for range 8 {
		require.ErrorIs(t, <-results, want)
	}
	require.EqualValues(t, 1, calls.Load())
	require.ErrorIs(t, h.Close(), want, "later closes must retain the original result")
}

type lifecycleCaptureInterface struct {
	path    string
	handle  *pcap.Handle
	offline bool
}

func (i *lifecycleCaptureInterface) Name() string                  { return "lifecycle-source" }
func (i *lifecycleCaptureInterface) IsOffline() bool               { return i.offline }
func (i *lifecycleCaptureInterface) Handle() (*pcap.Handle, error) { return i.handle, nil }
func (f *lifecycleCaptureInterface) SetCaptureFileHandle() error   { return f.SetHandle() }

func (i *lifecycleCaptureInterface) SetHandle() (err error) {
	i.handle, err = pcap.OpenOffline(i.path)
	return err
}

// lifecycleOfflineCapture uses an offline backing file for the synthetic admission
// attachment. Classification changes only after activation: no real offline
// source is given socket admission, and EOF is benign for the cleanup fixture.
func lifecycleOfflineCapture(path string, attachment *lifecycleAttachment) *lifecycleCaptureInterface {
	source := &lifecycleCaptureInterface{path: path}
	attachment.activate = func() { source.offline = true }
	return source
}

type lifecycleFilterInstaller struct{ attachment *lifecycleAttachment }

func (i lifecycleFilterInstaller) Prepare(context.Context, *pcap.Handle, string, string) (capture.PreparedFilter, error) {
	return i.attachment, nil
}

type lifecycleAttachment struct {
	entered, release chan struct{}
	once             sync.Once
	cancel           func()
	activate         func()
}

func (a *lifecycleAttachment) Activate() error {
	if a.activate != nil {
		a.activate()
	}
	return nil
}
func (a *lifecycleAttachment) Close() error {
	a.once.Do(func() { a.cancel(); close(a.entered) })
	<-a.release
	return nil
}

func TestHunterStartRetainsStoreUntilCaptureOwnerActuallyExits(t *testing.T) {
	for _, test := range []struct{ terminal, deadline bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		terminal := test.terminal
		name := "caller cancellation"
		if terminal {
			name = "first terminal fault"
		}
		if test.deadline {
			name += " total deadline"
		}
		t.Run(name, func(t *testing.T) {
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			h, err := New(Config{HunterID: "edge", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, NoFilterPolicy: "allow"})
			require.NoError(t, err)
			clock := manualclock.New()
			if test.deadline {
				h.shutdownClock = clock
			}
			h.packetSpool = spool
			file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
			require.NoError(t, err)
			require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
			require.NoError(t, file.Close())
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			firstFault := errors.New("first capture startup fault")
			attachment := &lifecycleAttachment{entered: make(chan struct{}), release: make(chan struct{}), cancel: cancel}
			release := sync.OnceFunc(func() { close(attachment.release) })
			t.Cleanup(release)
			var installer capture.FilterInstaller = stopAdmissionFaultInstaller{FilterInstaller: lifecycleFilterInstaller{attachment}, fail: cancel}
			if terminal {
				// The terminal admission fence now rejects a provider-time fault
				// before any source exists. Fault after preparing a real attachment
				// so this test still proves joined cleanup retains the store.
				installer = stopAdmissionFaultInstaller{FilterInstaller: lifecycleFilterInstaller{attachment}, fail: func() { h.failTerminal(firstFault) }}
			}
			h.captureManager = huntercapture.New(huntercapture.Config{BufferSize: 8, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
				return []pcaptypes.PcapInterface{lifecycleOfflineCapture(file.Name(), attachment)}
			}}, context.Background())
			h.filterManager = filtering.New("edge", h.captureManager, h)
			finished := make(chan error, 1)
			go func() { finished <- h.Start(ctx) }()
			select {
			case <-attachment.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("capture owner did not reach cleanup barrier")
			}
			require.ErrorIs(t, h.Close(), ErrHunterRunning)
			second, err := packetspool.Open(config)
			if second != nil {
				require.NoError(t, second.Close())
			}
			require.ErrorIs(t, err, securestore.ErrLocked, "stalled capture must retain exclusive durable ownership")
			select {
			case err := <-finished:
				t.Fatalf("Start returned before capture cleanup completed: %v", err)
			default:
			}
			if test.deadline {
				shutdownTestTimers(t, clock)
				clock.Advance(10*time.Second - time.Nanosecond)
				h.requestShutdown()
				select {
				case err := <-finished:
					t.Fatalf("early total result: %v", err)
				default:
				}
				clock.Advance(time.Nanosecond)
				select {
				case err := <-finished:
					var result *huntershutdown.Error
					require.ErrorAs(t, err, &result)
					require.ErrorIs(t, err, context.DeadlineExceeded)
					require.False(t, result.OwnerJoined)
					if terminal {
						require.ErrorIs(t, err, firstFault)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("total deadline did not return while capture cleanup was blocked")
				}
				require.ErrorIs(t, h.Close(), ErrHunterRunning)
				select {
				case <-h.RunDone():
					t.Fatal("capture owner was claimed joined")
				default:
				}
				release()
				shutdownTestWait(t, h.RunDone())
			} else {
				release()
				select {
				case err := <-finished:
					if terminal {
						require.ErrorIs(t, err, firstFault)
					} else {
						require.NoError(t, err)
						require.NoError(t, h.terminalError())
					}
				case <-time.After(5 * time.Second):
					t.Fatal("hunter did not join released capture owner")
				}
			}
			// No successor route may be created after canceled source setup.
			require.Nil(t, h.connectionManager)
			require.NoError(t, h.Close())
			reopened, err := packetspool.Open(config)
			require.NoError(t, err)
			require.NoError(t, reopened.Close())
			require.ErrorIs(t, h.Start(context.Background()), ErrHunterClosed)
		})
	}
}
