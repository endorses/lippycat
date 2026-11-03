//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

func finiteTestRouting(t *testing.T, parents ...context.Context) *tapVoIPRouting {
	t.Helper()
	cfg := voipprocessor.DefaultConfig()
	cfg.ApplicationFilter = tapAdmissionFilter{}
	routing, err := newTapVoIPRouting(cfg, *voip.GetConfig(), 1, nil, time.Millisecond, []string{"capture"})
	require.NoError(t, err)
	t.Cleanup(routing.Close)
	parent := t.Context()
	if len(parents) > 0 {
		parent = parents[0]
	}
	routing.Start(parent)
	return routing
}

func TestTapFiniteTCPFinishDrainsParsersAndClosesInjection(t *testing.T) {
	routing := finiteTestRouting(t)
	at := time.Unix(1700000000, 123)
	seq := uint32(1)
	for i := 0; i < 8; i++ {
		message := []byte(fmt.Sprintf("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: finite-%d\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", i))
		require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", seq, message, at)))
		seq += uint32(len(message))
	}
	// No FIN/RST or wait for parser progress: Finish owns the complete native
	// EOF -> queued parser -> sink -> closed injection handoff.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, routing.FinishCapture(ctx))
	var ids []string
	for injected := range routing.injection {
		ids = append(ids, injected.Metadata.GetSip().GetCallId())
		require.Equal(t, at, injected.PacketInfo.Packet.Metadata().Timestamp)
		if injected.AfterProcess != nil {
			injected.AfterProcess()
		}
	}
	require.Len(t, ids, 8)
	for i, id := range ids {
		require.Equal(t, fmt.Sprintf("finite-%d", i), id)
	}
	require.Len(t, routing.children[0].ActiveCalls(), 8, "finishing framing must retain registry state until downstream output drains")
	require.NoError(t, routing.FinishCapture(ctx))
}

func TestTapFiniteTCPFinishWaitsForTerminalOutput(t *testing.T) {
	routing := finiteTestRouting(t)
	message := []byte("SIP/2.0 200 OK\r\nCall-ID: terminal-output\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, message, time.Unix(100, 0))))
	var after func()
	select {
	case injected := <-routing.injection:
		after = injected.AfterProcess
		require.NotNil(t, after)
	case <-time.After(5 * time.Second):
		t.Fatal("terminal output did not reach injection consumer")
	}
	defer after()
	result := make(chan error, 1)
	go func() { result <- routing.FinishCapture(t.Context()) }()
	select {
	case err := <-result:
		t.Fatalf("finish abandoned pending output callback: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	after()
	select {
	case err := <-result:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("finish did not join after output completion")
	}
	_, ok := <-routing.injection
	require.False(t, ok)
}

func TestTapTCPAbortJoinsPendingTerminalOutput(t *testing.T) {
	for _, closeOwner := range []bool{false, true} {
		t.Run(fmt.Sprintf("close-%t", closeOwner), func(t *testing.T) {
			routing := finiteTestRouting(t)
			message := []byte("SIP/2.0 200 OK\r\nCall-ID: canceled-output\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
			require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, message, time.Unix(100, 0))))
			select {
			case injected := <-routing.injection:
				require.NotNil(t, injected.AfterProcess)
				defer injected.AfterProcess()
			case <-time.After(5 * time.Second):
				t.Fatal("terminal output did not reach injection consumer")
			}
			result := make(chan error, 1)
			if closeOwner {
				go func() { routing.Close(); result <- nil }()
			} else {
				ctx, cancel := context.WithCancel(t.Context())
				go func() { result <- routing.FinishCapture(ctx) }()
				cancel()
			}
			select {
			case err := <-result:
				if !closeOwner {
					require.ErrorIs(t, err, context.Canceled)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("aborted capture waited for a dead output consumer")
			}
			_, ok := <-routing.injection
			require.False(t, ok, "injection closes only after all senders join")
			routing.Close()
		})
	}
}

func TestTapRoutingStartCancellationReleasesPendingSinkBeforeFinish(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	routing := finiteTestRouting(t, ctx)
	message := []byte("SIP/2.0 200 OK\r\nCall-ID: parent-canceled-output\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n")
	require.True(t, routing.AssemblePacket(tapTCPPacket(t, "capture", 1, message, time.Unix(100, 0))))
	select {
	case injected := <-routing.injection:
		require.NotNil(t, injected.AfterProcess)
		defer injected.AfterProcess()
	case <-time.After(5 * time.Second):
		t.Fatal("terminal output did not reach injection consumer")
	}
	cancel()
	// The parent abort must reach parser and sink handshakes before the source
	// can call FinishCapture, which may itself depend on joining raw workers.
	select {
	case <-routing.workerCtx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("runtime cancellation did not reach parser owner")
	}
	done := make(chan struct{})
	go func() { routing.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("parent-canceled routing retained a sink waiting for dead output")
	}
}
