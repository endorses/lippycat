//go:build hunter || all

package capture

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedcapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

// This fixture supplies a file-backed libpcap handle through the injected live
// provider. It requires no capture privileges and claims no live-only capability.
type compilerLiveSource struct{ *startupTestInterface }

func (*compilerLiveSource) IsOffline() bool { return false }

type compilerHoldInstaller struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	ctx     context.Context
}

func (i *compilerHoldInstaller) Prepare(ctx context.Context, h *pcap.Handle, _ string, expression string) (sharedcapture.PreparedFilter, error) {
	i.ctx = ctx
	if err := h.SetBPFFilter(expression); err != nil {
		return nil, errors.New("fixture filter install failed")
	}
	return compilerFixtureAttachment{}, nil
}
func (i *compilerHoldInstaller) RecordObservedPacket(string, []byte) {
	i.once.Do(func() { close(i.entered) })
	select {
	case <-i.release:
	case <-i.ctx.Done():
	}
}

type compilerFixtureAttachment struct{}

func (compilerFixtureAttachment) Activate() error { return nil }
func (compilerFixtureAttachment) Close() error    { return nil }

func activeCompilerManager(t *testing.T) (*Manager, *sharedcapture.CaptureCompilerLease, *atomic.Int32) {
	t.Helper()
	installer := &compilerHoldInstaller{entered: make(chan struct{}), release: make(chan struct{})}
	var records atomic.Int32
	var opens atomic.Int32
	m := New(Config{HunterID: "edge", BufferSize: 8, OnOriginalRecord: func() { records.Add(1) }, FilterInstaller: installer, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		opens.Add(1)
		return []pcaptypes.PcapInterface{&compilerLiveSource{&startupTestInterface{path: startupCapturePath(t, 1)}}}
	}}, t.Context())
	var callerLease *sharedcapture.CaptureCompilerLease
	var calls int
	m.captureOptions.OnCaptureCompilerReady = func(lease *sharedcapture.CaptureCompilerLease) error { calls++; callerLease = lease; return nil }
	require.NoError(t, m.Start(nil))
	<-installer.entered
	require.Equal(t, 1, calls)
	m.resultMu.Lock()
	stored := m.activeGeneration.compiler
	m.resultMu.Unlock()
	require.Same(t, callerLease, stored, "manager must preserve caller hook and retain that generation's exact lease")
	t.Cleanup(func() { close(installer.release); m.Stop() })
	require.EqualValues(t, 1, opens.Load())
	return m, callerLease, &records
}

func TestActiveCaptureValidationUsesInstalledSourceCompiler(t *testing.T) {
	m, _, records := activeCompilerManager(t)
	// The unstarted injected-provider path defers this unknown-context expression.
	// The actual file-backed active handle must reject it rather than defer again.
	require.True(t, m.packetBuffer.Send(sharedcapture.PacketInfo{Interface: "old-queued"}))
	epoch := m.ActiveCaptureEpoch()
	buffer := m.packetBuffer
	beforeRecords := records.Load()
	generation := m.activeGeneration
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("udp")))
	err := m.ValidateCaptureFilters(preflightBPF("ip broadcast"))
	require.Error(t, err)
	err = m.ValidateCaptureFilters(preflightBPF("udp and SECRET_INVALID ("))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET_INVALID")
	require.Same(t, buffer, m.packetBuffer)
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	require.Equal(t, beforeRecords, records.Load(), "validation must not read another record")
	require.Same(t, generation, m.activeGeneration)
	require.True(t, m.CaptureActive())
	select {
	case packet := <-buffer.Receive():
		require.Equal(t, "old-queued", packet.Interface)
	case <-time.After(time.Second):
		t.Fatal("validation drained old retained work")
	}
	m.baseFilter = "udp and SECRET_BASE ("
	err = m.ValidateCaptureFilters(preflightBPF("udp"))
	require.Error(t, err, "the full configured and remote expression must reach the active compiler")
	require.NotContains(t, err.Error(), "SECRET_BASE")
	m.baseFilter = ""
	require.NoError(t, m.ValidateCaptureFilters([]*management.Filter{{Id: "foreign", Type: management.FilterType_FILTER_BPF, Enabled: true, Pattern: "udp and (", TargetHunters: []string{"other"}}}), "projection must precede actual-handle compilation")
}

func TestActiveCaptureValidationRejectsClosedLeaseWithoutFallback(t *testing.T) {
	m, lease, _ := activeCompilerManager(t)
	epoch := m.ActiveCaptureEpoch()
	require.NoError(t, lease.Close())
	require.False(t, lease.AllSourcesJoined(), "revocation alone does not retire an active physical source")
	err := m.ValidateCaptureFilters(preflightBPF("udp"))
	require.ErrorIs(t, err, sharedcapture.ErrCaptureCompilerExpired)
	require.True(t, m.CaptureActive(), "revoking compiler capability must not stop source ownership")
	require.Equal(t, epoch, m.ActiveCaptureEpoch())
	m.Stop()
	m.resultMu.Lock()
	finished, compiler := m.activeGeneration.finished, m.activeGeneration.compiler
	m.resultMu.Unlock()
	require.True(t, finished)
	require.Nil(t, compiler, "joined generation must release its compiler reference")
	require.NoError(t, m.ValidateCaptureFilters(preflightBPF("udp")), "a fully joined source uses ordinary preflight for a possible new start")
}

func TestCaptureManagerCompilerCallerFailureIsSafeAndDoesNotPublishLease(t *testing.T) {
	cause := errors.New("SECRET caller compiler failure")
	m := New(Config{HunterID: "edge", BufferSize: 8, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&startupTestInterface{path: startupCapturePath(t, 0)}}
	}}, t.Context())
	defer m.Stop()
	var callerLease *sharedcapture.CaptureCompilerLease
	m.captureOptions.OnCaptureCompilerReady = func(lease *sharedcapture.CaptureCompilerLease) error { callerLease = lease; return cause }
	err := m.Start(nil)
	require.ErrorIs(t, err, cause)
	require.NotContains(t, err.Error(), "SECRET")
	require.NotNil(t, callerLease)
	_, err = callerLease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, sharedcapture.ErrCaptureCompilerExpired)
	m.resultMu.Lock()
	compiler := m.activeGeneration.compiler
	m.resultMu.Unlock()
	require.Nil(t, compiler)
	require.Empty(t, m.ActiveCaptureEpoch())
	require.False(t, m.CaptureActive())
}
