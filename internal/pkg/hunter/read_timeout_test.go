//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterReadTimeoutCheckedBeforeStoresAndOwnedDiagnostics(t *testing.T) {
	for _, ms := range []int{-1, pcaptypes.MaxPcapReadTimeoutMS + 1} {
		root := filepath.Join(t.TempDir(), "uncreated")
		called := false
		h, err := New(Config{HunterID: "timeout", ProcessorAddr: "processor:55555", ReadTimeoutMS: &ms, EventSpoolDir: root, CaptureInterfaces: func() []pcaptypes.PcapInterface { called = true; return nil }})
		require.Nil(t, h)
		require.ErrorContains(t, err, "pcap_timeout_ms")
		require.False(t, called)
		_, err = os.Stat(root)
		require.ErrorIs(t, err, os.ErrNotExist)
	}
	ms := 0
	h, err := New(Config{HunterID: "timeout", ProcessorAddr: "processor:55555", ReadTimeoutMS: &ms})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	ms = 900
	status := h.CaptureReadTimeoutDiagnostics()
	require.Equal(t, 0, *status.RequestedMS)
	require.Equal(t, 200, *status.EffectiveConfiguredMS)
	require.Equal(t, "configured", status.Status)
	require.Equal(t, "milliseconds", status.Units)
	*status.RequestedMS = 17
	require.Zero(t, *h.CaptureReadTimeoutDiagnostics().RequestedMS)
	offline := &Hunter{config: Config{OfflineFiles: []string{"input.pcap"}, ReadTimeoutMS: &ms}}
	status = offline.CaptureReadTimeoutDiagnostics()
	require.Equal(t, "inapplicable", status.Status)
	require.Nil(t, status.EffectiveConfiguredMS)
	require.Equal(t, "offline-file", status.Scope)
	legacy := (&Hunter{}).CaptureReadTimeoutDiagnostics()
	require.Equal(t, "legacy-global", legacy.Status)
	require.Nil(t, legacy.RequestedMS)
	require.Nil(t, legacy.EffectiveConfiguredMS)
}

type timeoutOwnedSource struct {
	lifecycleCaptureInterface
	requested []int
	buffer    []int
	cancel    context.CancelFunc
}

func (s *timeoutOwnedSource) ConfigureKernelBuffer(bytes int) error {
	s.buffer = append(s.buffer, bytes)
	return nil
}
func (s *timeoutOwnedSource) ConfigureReadTimeout(ms int) error {
	s.requested = append(s.requested, ms)
	return nil
}
func (f *timeoutOwnedSource) SetCaptureFileHandle() error { return f.SetHandle() }

func (s *timeoutOwnedSource) SetHandle() error {
	if err := s.lifecycleCaptureInterface.SetHandle(); err != nil {
		return err
	}
	s.offline = true // Synthetic live startup uses a finite file only after configuration.
	s.cancel()
	return nil
}
func TestHunterReadTimeoutReachesOwnedSourceWithoutGlobalReread(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	path := filepath.Join(t.TempDir(), "source.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	source := &timeoutOwnedSource{lifecycleCaptureInterface: lifecycleCaptureInterface{path: path}, cancel: cancel}
	buffer := 65536
	ms := 350
	h, err := New(Config{HunterID: "timeout-owned", ProcessorAddr: "127.0.0.1:1", ReadTimeoutMS: &ms, KernelBufferBytes: &buffer, CaptureInterfaces: func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{source} }})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	buffer = 999
	viper.Set("pcap_buffer_size", 1024)
	ms = 900
	viper.Set("pcap_timeout_ms", 700)
	done := make(chan error, 1)
	go func() { done <- h.Start(ctx) }()
	select {
	case err := <-done:
		// SetHandle cancels before any transport can be accepted. Cancellation
		// may prevent route creation entirely; an already-created route instead
		// reports joined incomplete delivery. Neither path processes products.
		if err != nil {
			require.ErrorIs(t, err, huntershutdown.ErrIncompleteDelivery)
			require.ErrorIs(t, err, forwarding.ErrDeliveryIncomplete)
			var outcome *huntershutdown.Error
			require.ErrorAs(t, err, &outcome)
			require.True(t, outcome.OwnerJoined)
		}
		require.NoError(t, h.terminalError())
		require.Zero(t, h.statsCollector.GetCaptured())
		require.Zero(t, h.statsCollector.GetMatched())
		require.Zero(t, h.statsCollector.GetForwarded())
	case <-time.After(5 * time.Second):
		t.Fatal("canceled configured source did not join")
	}
	require.Equal(t, []int{350}, source.requested)
	require.Equal(t, []int{65536}, source.buffer)
	require.Equal(t, 65536, *h.config.KernelBufferBytes)
	require.Equal(t, 350, *h.CaptureReadTimeoutDiagnostics().RequestedMS)
}
