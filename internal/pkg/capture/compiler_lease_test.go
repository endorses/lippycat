package capture

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type compilerOfflineSource struct{ *mockPcapInterface }

func (*compilerOfflineSource) IsOffline() bool { return true }

type compilerSetupSource struct {
	*mockPcapInterface
	opened chan struct{}
	wait   <-chan struct{}
}

func (s *compilerSetupSource) SetHandle() error {
	if s.wait != nil {
		<-s.wait
	}
	if s.opened != nil {
		close(s.opened)
	}
	return s.mockPcapInterface.SetHandle()
}

func compilerTestSource(h *pcap.Handle, index uint32, name string) captureCompilerSource {
	return captureCompilerSource{index: index, name: name, link: h.LinkType(), snaplen: h.SnapLen(), handle: h}
}

func TestCaptureCompilerLeaseProgramsAreDetachedAndDoNotChangeCapture(t *testing.T) {
	h := readinessHandle(t)
	require.NoError(t, h.SetBPFFilter("udp"))
	lease := newCaptureCompilerLease(t.Context(), "generation", []captureCompilerSource{compilerTestSource(h, 2, "actual-source")})
	result, err := lease.Compile(t.Context(), "tcp")
	require.NoError(t, err)
	require.Equal(t, lease.GenerationID(), result.GenerationID)
	require.Len(t, result.Sources, 1)
	require.EqualValues(t, 2, result.Sources[0].SourceIndex)
	require.Equal(t, "actual-source", result.Sources[0].SourceName)
	require.Equal(t, h.LinkType(), result.Sources[0].LinkType)
	require.Equal(t, h.SnapLen(), result.Sources[0].Snaplen)
	original := append([]pcap.BPFInstruction(nil), result.Sources[0].Instructions...)
	require.NotEmpty(t, original)
	result.Sources[0].Instructions[0].Code ^= 0xffff
	again, err := lease.Compile(t.Context(), "tcp")
	require.NoError(t, err)
	require.Equal(t, original, again.Sources[0].Instructions)
	packet, _, err := h.ReadPacketData()
	require.NoError(t, err, "compiling a TCP filter must leave the installed UDP filter and file cursor unchanged")
	require.NotEmpty(t, packet)
}

func TestCaptureCompilerLeaseRevocationAndCallerCancellation(t *testing.T) {
	h := readinessHandle(t)
	ctx, cancel := context.WithCancel(t.Context())
	lease := newCaptureCompilerLease(ctx, "generation", []captureCompilerSource{compilerTestSource(h, 0, "source")})
	queryCtx, queryCancel := context.WithCancel(t.Context())
	queryCancel()
	result, err := lease.Compile(queryCtx, "udp")
	require.ErrorIs(t, err, context.Canceled)
	require.Empty(t, result)
	_, err = lease.Compile(t.Context(), "udp")
	require.NoError(t, err, "a cancelled query must not revoke the capture generation")
	cancel()
	_, err = lease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, h.SetBPFFilter("udp"), "lease cancellation must not close capture")
	other := newCaptureCompilerLease(t.Context(), "other", []captureCompilerSource{compilerTestSource(h, 0, "source")})
	require.NoError(t, other.Close())
	_, err = other.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	require.NoError(t, h.SetBPFFilter("udp"), "closing compiler capability must not close capture")
}

func TestCaptureCompilerLeaseNoPartialResultsOnFailure(t *testing.T) {
	h1, h2 := readinessHandle(t), readinessHandle(t)
	lease := newCaptureCompilerLease(t.Context(), "generation", []captureCompilerSource{compilerTestSource(h2, 1, "second"), compilerTestSource(h1, 0, "first")})
	result, err := lease.Compile(t.Context(), "udp")
	require.NoError(t, err)
	require.Equal(t, "first", result.Sources[0].SourceName)
	require.Equal(t, "second", result.Sources[1].SourceName)
	h2.Close()
	result, err = lease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	require.ErrorIs(t, err, io.EOF)
	require.Empty(t, result, "a second-source failure cannot return the first compiled program")
	result, err = newCaptureCompilerLease(t.Context(), "generation", []captureCompilerSource{compilerTestSource(h1, 0, "source")}).Compile(t.Context(), "udp and SECRET_INVALID (")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET_INVALID")
	require.Empty(t, result)
}

func TestCaptureCompilerReadinessPrecedesActivationWithoutReadingPackets(t *testing.T) {
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	var observed, hookCalls atomic.Int32
	var lease *CaptureCompilerLease
	activated := false
	err := InitWithBufferReadyChecked(t.Context(), []pcaptypes.PcapInterface{&compilerOfflineSource{&mockPcapInterface{name: "first", handle: readinessHandle(t)}}, &compilerOfflineSource{&mockPcapInterface{name: "second", handle: readinessHandle(t)}}}, "udp", buffer, func(links []layers.LinkType, err error) {
		require.NoError(t, err)
		require.True(t, activated)
		require.Len(t, links, 2)
	}, CaptureOptions{SourceNodeID: "node", OnOriginalRecord: func() { observed.Add(1) }, OnCaptureCompilerReady: func(l *CaptureCompilerLease) error {
		hookCalls.Add(1)
		lease = l
		require.False(t, activated)
		require.Zero(t, observed.Load())
		require.Zero(t, buffer.Snapshot().TotalLength())
		result, err := l.Compile(t.Context(), "tcp")
		require.NoError(t, err)
		require.Len(t, result.Sources, 2)
		require.NotEmpty(t, result.GenerationID)
		return nil
	}, OnCaptureActivation: func(string) error {
		activated = true
		require.EqualValues(t, 1, hookCalls.Load())
		require.Zero(t, observed.Load())
		return nil
	}})
	require.NoError(t, err)
	require.EqualValues(t, 2, observed.Load(), "compilation must not consume or change either source's UDP record")
	require.True(t, lease.AllSourcesJoined())
	_, err = lease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	for range 2 {
		select {
		case <-buffer.Receive():
		case <-time.After(time.Second):
			t.Fatal("compiled TCP policy altered installed UDP capture")
		}
	}
}

func TestCaptureCompilerHookFailureClosesOnlyCandidate(t *testing.T) {
	old := readinessHandle(t)
	peers := []*pcap.Handle{readinessHandle(t), readinessHandle(t)}
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	cause := errors.New("compiler owner rejected readiness")
	var lease *CaptureCompilerLease
	var observed, activated int
	err := InitWithBufferReadyChecked(t.Context(), []pcaptypes.PcapInterface{&mockPcapInterface{name: "first", handle: peers[0]}, &mockPcapInterface{name: "second", handle: peers[1]}}, "udp", buffer, func(_ []layers.LinkType, err error) { require.ErrorIs(t, err, cause) }, CaptureOptions{SourceNodeID: "node", OnOriginalRecord: func() { observed++ }, OnCaptureActivation: func(string) error { activated++; return nil }, OnCaptureCompilerReady: func(l *CaptureCompilerLease) error { lease = l; return cause }})
	require.ErrorIs(t, err, cause)
	require.Zero(t, observed)
	require.Zero(t, activated)
	_, err = lease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	for _, peer := range peers {
		require.ErrorIs(t, peer.SetBPFFilter("udp"), io.EOF)
	}
	require.NoError(t, old.SetBPFFilter("udp"), "candidate rejection must not touch separately owned capture")
}

func TestCaptureCompilerLeaseUsesEveryActualLinkType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wireless.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(f).WriteFileHeader(8192, layers.LinkTypeIEEE802_11))
	require.NoError(t, f.Close())
	wireless, err := pcap.OpenOffline(path)
	require.NoError(t, err)
	defer wireless.Close()
	ethernet := readinessHandle(t)
	lease := newCaptureCompilerLease(t.Context(), "mixed", []captureCompilerSource{compilerTestSource(wireless, 0, "wireless"), compilerTestSource(ethernet, 1, "ethernet")})
	result, err := lease.Compile(t.Context(), "udp")
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeIEEE802_11, result.Sources[0].LinkType)
	require.Equal(t, 8192, result.Sources[0].Snaplen)
	require.Equal(t, layers.LinkTypeEthernet, result.Sources[1].LinkType)
	result, err = lease.Compile(t.Context(), "wlan type mgt")
	require.Error(t, err, "successful wireless compilation cannot hide an incompatible second source")
	require.Empty(t, result)
}

func TestCaptureCompilerHookRequiresSuccessfulAllSourcePreparation(t *testing.T) {
	cause := errors.New("second source failed")
	peers := []*pcap.Handle{readinessHandle(t), readinessHandle(t)}
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	called := false
	opened := make(chan struct{})
	err := InitWithBufferReadyChecked(t.Context(), []pcaptypes.PcapInterface{&compilerSetupSource{mockPcapInterface: &mockPcapInterface{name: "first", handle: peers[0]}, opened: opened}, &compilerSetupSource{mockPcapInterface: &mockPcapInterface{name: "second", handle: peers[1], setError: cause}, wait: opened}}, "udp", buffer, func(_ []layers.LinkType, err error) { require.ErrorIs(t, err, cause) }, CaptureOptions{OnCaptureCompilerReady: func(*CaptureCompilerLease) error { called = true; return nil }})
	require.ErrorIs(t, err, cause)
	require.False(t, called)
	for _, peer := range peers {
		require.ErrorIs(t, peer.SetBPFFilter("udp"), io.EOF)
	}
}

func TestCaptureCompilerLeaseRevokedWhenActivationHookFails(t *testing.T) {
	cause := errors.New("activation publication failed")
	buffer := NewPacketBuffer(t.Context(), 8)
	defer buffer.Close()
	h := readinessHandle(t)
	var lease *CaptureCompilerLease
	var observed atomic.Int32
	err := InitWithBufferReadyChecked(t.Context(), []pcaptypes.PcapInterface{&compilerOfflineSource{&mockPcapInterface{name: "source", handle: h}}}, "udp", buffer, func(_ []layers.LinkType, err error) { require.ErrorIs(t, err, cause) }, CaptureOptions{SourceNodeID: "node", OnOriginalRecord: func() { observed.Add(1) }, OnCaptureCompilerReady: func(l *CaptureCompilerLease) error { lease = l; return nil }, OnCaptureActivation: func(string) error { return cause }})
	require.ErrorIs(t, err, cause)
	require.Zero(t, observed.Load())
	require.NotNil(t, lease)
	_, err = lease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	require.ErrorIs(t, h.SetBPFFilter("udp"), io.EOF)
}

func TestCaptureCompilerPhysicalJoinWaitRequiresEverySourceRetiring(t *testing.T) {
	retired, active, joined := &atomic.Bool{}, &atomic.Bool{}, &atomic.Bool{}
	retired.Store(true)
	joined.Store(true)
	lease := newCaptureCompilerLease(t.Context(), "mixed", []captureCompilerSource{{closed: retired, joined: joined}, {closed: active, joined: &atomic.Bool{}, joinedDone: make(chan struct{})}})
	require.False(t, lease.AllSourcesRetiring())
	require.ErrorIs(t, lease.WaitForSourcesJoined(t.Context()), ErrCaptureCompilerExpired)
	active.Store(true)
	require.True(t, lease.AllSourcesRetiring())
	ctx, cancel := context.WithCancel(t.Context())
	waiting := make(chan error, 1)
	go func() { waiting <- lease.WaitForSourcesJoined(ctx) }()
	cancel()
	require.ErrorIs(t, <-waiting, context.Canceled)
}
