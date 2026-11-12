//go:build tap || all

package tap

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
)

type startupJoinSink struct{ closed atomic.Bool }

func (*startupJoinSink) HandleEvent(context.Context, events.Event) error { return nil }
func (*startupJoinSink) Flush(context.Context) error                     { return nil }
func (s *startupJoinSink) Close(context.Context) error                   { s.closed.Store(true); return nil }

type startupJoinNative struct{ abort func() }

func (*startupJoinNative) AssemblePacket(capture.PacketInfo) bool { return false }
func (*startupJoinNative) QuiescePolicy(context.Context) error    { return nil }
func (*startupJoinNative) ResumePolicy(context.Context) error     { return nil }
func (o *startupJoinNative) AbortCapture()                        { o.abort() }

func TestTapStartupFailureJoinsInstalledNativeBeforeClosingOutputs(t *testing.T) {
	config := processor.Config{ProcessorID: "startup-native", ListenAddr: "127.0.0.1:invalid-port", FilterFile: filepath.Join(t.TempDir(), "managed", "filters.yaml")}
	p, err := processor.New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Shutdown()) })
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused-before-listen-failure"}})
	p.SetPacketSource(local)
	sink := &startupJoinSink{}
	require.NoError(t, p.RegisterEventSink(sink))
	entered, release, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	owner := &startupJoinNative{abort: func() { once.Do(func() { close(entered) }); <-joined }}
	runtime := &tapRuntime{processor: p, localSource: local, capturePass: func(context.Context) (tapCapturePass, error) {
		local.SetTCPAssembler(owner)
		return tapCapturePass{Start: func() { go func() { <-release; close(joined) }() }, Close: func() error { owner.AbortCapture(); return nil }}, nil
	}}
	result := make(chan error, 1)
	go func() { result <- runtime.runWithContext(t.Context(), "startup test", config) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("startup failure did not abort installed native owner")
	}
	require.False(t, local.IsStarted(), "listener failure occurs before local source startup")
	outputClosedEarly := sink.closed.Load()
	close(release)
	select {
	case err := <-result:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("startup failure did not join runtime")
	}
	require.False(t, outputClosedEarly, "native callback must join before output closure")
	require.True(t, sink.closed.Load())
}
