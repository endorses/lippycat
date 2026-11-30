//go:build hunter || all

package connection

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type healthOfflineCaptureDevice struct {
	path   string
	handle *pcap.Handle
}

func (*healthOfflineCaptureDevice) Name() string                    { return "activation-health-fixture" }
func (*healthOfflineCaptureDevice) IsOffline() bool                 { return true }
func (d *healthOfflineCaptureDevice) Handle() (*pcap.Handle, error) { return d.handle, nil }
func (f *healthOfflineCaptureDevice) SetCaptureFileHandle() error   { return f.SetHandle() }

func (d *healthOfflineCaptureDevice) SetHandle() error {
	var err error
	d.handle, err = pcap.OpenOffline(d.path)
	return err
}

func TestHealthActivationReadDoesNotWaitForBlockedSourceSetupOrReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	entered := []chan struct{}{make(chan struct{}), make(chan struct{})}
	release := []chan struct{}{make(chan struct{}), make(chan struct{})}
	var releaseOnce [2]sync.Once
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	source := huntercapture.New(huntercapture.Config{HunterID: "activation-edge", BufferSize: 1, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		i := calls
		calls++
		close(entered[i])
		<-release[i]
		return []pcaptypes.PcapInterface{&healthOfflineCaptureDevice{path: path}}
	}}, t.Context())
	t.Cleanup(func() {
		for i := range release {
			releaseOnce[i].Do(func() { close(release[i]) })
		}
		source.Stop()
	})
	var terminal, sourceFault atomic.Bool
	m := &Manager{ctx: ctx, statsCollector: &mockStatsCollector{}, config: Config{
		HasTerminalFault: terminal.Load, HasSourceFault: sourceFault.Load,
		CaptureActivated: func() bool { return source.ActiveCaptureEpoch() != "" }, CaptureAuthorityAllowed: func(time.Time) bool { return true },
	}}
	m.status.State = "connected"
	for i := range 2 {
		result := make(chan error, 1)
		go func() {
			if i == 0 {
				result <- source.Start(nil)
			} else {
				result <- source.Restart(nil)
			}
		}()
		select {
		case <-entered[i]:
		case <-time.After(3 * time.Second):
			t.Fatal("source setup did not reach the opening barrier")
		}
		health := make(chan management.HunterStatus, 1)
		go func() { health <- m.calculateStatus() }()
		select {
		case status := <-health:
			require.Equal(t, management.HunterStatus_STATUS_WARNING, status)
		case <-time.After(3 * time.Second):
			t.Fatal("health polling blocked on the capture lifecycle mutex")
		}
		require.Empty(t, source.ActiveCaptureEpoch(), "a blocked reopen must not inherit an earlier generation's activation")
		select {
		case err := <-result:
			t.Fatalf("source completed before opening was released: %v", err)
		default:
		}
		releaseOnce[i].Do(func() { close(release[i]) })
		select {
		case err := <-result:
			require.NoError(t, err)
		case <-time.After(3 * time.Second):
			t.Fatal("source setup did not join")
		}
		require.NotEmpty(t, source.ActiveCaptureEpoch())
		require.Equal(t, management.HunterStatus_STATUS_HEALTHY, m.calculateStatus())
		waitCtx, stop := context.WithTimeout(t.Context(), 3*time.Second)
		err := source.Completion().Wait(waitCtx)
		stop()
		require.NoError(t, err)
	}
	terminal.Store(true)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
	terminal.Store(false)
	sourceFault.Store(true)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
	cancel()
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
	sourceFault.Store(false)
	require.Equal(t, management.HunterStatus_STATUS_STOPPING, m.calculateStatus())
}
