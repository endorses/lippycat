package source

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

type sourceTCPPolicyOwner struct {
	quiesce func(context.Context) error
	resume  func(context.Context) error
	abort   func()
}

func (*sourceTCPPolicyOwner) AssemblePacket(capture.PacketInfo) bool    { return true }
func (o *sourceTCPPolicyOwner) QuiescePolicy(ctx context.Context) error { return o.quiesce(ctx) }
func (o *sourceTCPPolicyOwner) ResumePolicy(ctx context.Context) error  { return o.resume(ctx) }
func (o *sourceTCPPolicyOwner) AbortCapture()                           { o.abort() }

func TestLocalPolicyBoundaryDrainsAsyncTCPBeforeApply(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{Interfaces: []string{"test0"}, BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 5, BatchBuffer: 4})
	installLocalCaptureFixture(t, s)
	sourceCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx, s.cancel, s.started = sourceCtx, cancel, true
	s.captureDone = make(chan struct{})
	close(s.captureDone)
	s.batchingDone = make(chan struct{})
	pb := capture.NewPacketBuffer(sourceCtx, 1)
	s.packetBuffer.Store(pb)
	s.wg.Add(1)
	go func() { defer close(s.batchingDone); s.batchingLoopWithWorkers(1) }()
	injected := make(chan InjectedPacket, 1)
	s.SetTCPInjectionChannel(injected)
	processed := make(chan struct{})
	var applied, resumed atomic.Bool
	s.SetTCPAssembler(&sourceTCPPolicyOwner{
		quiesce: func(context.Context) error {
			// The raw workers have already stopped. A pending terminal parser needs
			// its accepted output processed before it can join.
			injected <- InjectedPacket{PacketInfo: buildUDPPacket(t, 5060, "OPTIONS sip:old@example.test SIP/2.0\r\n"), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "old-owner"}}, AfterProcess: func() { close(processed) }}
			<-processed
			return nil
		},
		resume: func(context.Context) error { require.True(t, applied.Load()); resumed.Store(true); return nil },
		abort:  func() {},
	})
	consumerDone := make(chan struct{})
	go func() {
		defer close(consumerDone)
		for batch := range s.batches {
			require.False(t, applied.Load(), "old output crossed authority change")
			batch.RunAfterProcess()
		}
	}()
	require.NoError(t, s.ApplyPolicyBoundary(t.Context(), "udp", func() error {
		select {
		case <-processed:
		default:
			t.Fatal("policy changed before asynchronous parser output drained")
		}
		applied.Store(true)
		return nil
	}))
	require.True(t, resumed.Load())
	cancel()
	s.packetBuffer.Load().Close()
	s.wg.Wait()
	close(s.batches)
	<-consumerDone
}

func TestLocalStopJoinsTCPSourceOwnerWhileParentLives(t *testing.T) {
	parent, cancelParent := context.WithCancel(t.Context())
	defer cancelParent()
	s := NewLocalSource(DefaultLocalSourceConfig())
	s.ctx, s.cancel = context.WithCancel(parent)
	var aborted atomic.Bool
	s.SetTCPAssembler(&sourceTCPPolicyOwner{abort: func() { require.ErrorIs(t, s.ctx.Err(), context.Canceled); aborted.Store(true) }})
	s.Stop()
	require.True(t, aborted.Load())
	require.NoError(t, parent.Err())
}

type policyOfflineCaptureFixture struct{ *localCaptureFixture }

func (*policyOfflineCaptureFixture) IsOffline() bool { return true }

func TestLocalStopFencesConcurrentPolicyWithIndependentCallerContext(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{Interfaces: []string{"test0"}, BatchBuffer: 4})
	installLocalCaptureFixture(t, s)
	fixture := s.config.CaptureInterfaces
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&policyOfflineCaptureFixture{fixture()[0].(*localCaptureFixture)}}
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var applied, resumed atomic.Bool
	s.SetTCPAssembler(&sourceTCPPolicyOwner{
		quiesce: func(ctx context.Context) error { close(entered); <-release; return nil },
		resume:  func(context.Context) error { resumed.Store(true); return nil },
		abort:   func() { once.Do(func() { close(release) }) },
	})
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	started := make(chan error, 1)
	go func() { started <- s.Start(parent) }()
	require.Eventually(t, s.IsStarted, time.Second, time.Millisecond)
	boundary := make(chan error, 1)
	go func() {
		boundary <- s.ApplyPolicyBoundary(context.Background(), "udp", func() error { applied.Store(true); return nil })
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("boundary did not enter parser quiesce")
	}
	stopped := make(chan struct{})
	go func() { s.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop did not join policy/source owners")
	}
	require.Error(t, <-boundary)
	require.NoError(t, <-started)
	require.False(t, applied.Load(), "independent management context must not outlive source authority")
	require.False(t, resumed.Load(), "source Stop must not resurrect a parser generation")
	require.NoError(t, parent.Err())
	// A processor barrier admitted before cancellation may remain buffered on
	// the closed channel. Drain that accepted prefix and verify terminal EOF.
	for batch := range s.Batches() {
		require.Empty(t, batch.Envelopes)
		batch.RunAfterProcess()
	}
	require.False(t, applied.Load())
	require.False(t, resumed.Load())
}

func TestLocalStopBeforeStartPreservesTCPSourceOwner(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{Interfaces: []string{"test0"}, BatchBuffer: 4})
	installLocalCaptureFixture(t, s)
	fixture := s.config.CaptureInterfaces
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&policyOfflineCaptureFixture{fixture()[0].(*localCaptureFixture)}}
	}
	var aborted atomic.Bool
	s.SetTCPAssembler(&sourceTCPPolicyOwner{abort: func() { aborted.Store(true) }})
	s.Stop()
	require.False(t, aborted.Load(), "Stop before Start cannot close an owner that has no source lifetime")
	done := make(chan error, 1)
	go func() { done <- s.Start(t.Context()) }()
	require.Eventually(t, s.IsStarted, time.Second, time.Millisecond)
	// Startup owns this gate through capture readiness and worker publication.
	s.boundaryMu.Lock()
	s.boundaryMu.Unlock()
	require.False(t, aborted.Load(), "the subsequent Start must remain usable")
	s.Stop()
	require.NoError(t, <-done)
	require.True(t, aborted.Load(), "a started lifetime must join its parser owner")
	for batch := range s.Batches() {
		batch.RunAfterProcess()
	}
}
