//go:build tap || all

package tap

import (
	"context"
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/stretchr/testify/require"
)

func TestTapCapturePassReplacementJoinsPreviousBeforeStartingNext(t *testing.T) {
	var order []string
	var contexts []context.Context
	passes := &tapCapturePasses{lifetime: t.Context()}
	passes.factory = func(ctx context.Context) (tapCapturePass, error) {
		contexts = append(contexts, ctx)
		order = append(order, "create")
		return tapCapturePass{Start: func() { order = append(order, "start") }, Close: func() error {
			require.ErrorIs(t, ctx.Err(), context.Canceled)
			order = append(order, "join")
			return nil
		}}, nil
	}
	require.NoError(t, passes.replace(t.Context()))
	setup, cancel := context.WithCancel(t.Context())
	require.NoError(t, passes.replace(setup))
	cancel()
	require.NoError(t, contexts[1].Err(), "completed setup does not own the running native pass")
	require.Equal(t, []string{"create", "start", "join", "create", "start"}, order)
	require.NoError(t, passes.close())
	require.NoError(t, passes.close())
	require.Equal(t, []string{"create", "start", "join", "create", "start", "join"}, order)
}

func TestTapCapturePassCanceledSetupJoinsUnpublishedOwner(t *testing.T) {
	setup, cancel := context.WithCancel(t.Context())
	joined := make(chan struct{})
	closed := false
	passes := &tapCapturePasses{lifetime: t.Context(), factory: func(ctx context.Context) (tapCapturePass, error) {
		go func() { <-ctx.Done(); close(joined) }()
		cancel()
		return tapCapturePass{Start: func() { t.Error("canceled owner started") }, Close: func() error {
			<-joined
			closed = true
			return nil
		}}, nil
	}}
	require.ErrorIs(t, passes.replace(setup), context.Canceled)
	require.True(t, closed)
	require.Nil(t, passes.current)
	require.NoError(t, passes.close())
}

func TestTapCapturePassCleanupFailurePreventsReplacement(t *testing.T) {
	failure := errors.New("release native resources")
	created, closed := 0, 0
	passes := &tapCapturePasses{lifetime: t.Context(), factory: func(context.Context) (tapCapturePass, error) {
		created++
		return tapCapturePass{Close: func() error {
			closed++
			if closed == 1 {
				return failure
			}
			return nil
		}}, nil
	}}
	require.NoError(t, passes.replace(t.Context()))
	require.ErrorIs(t, passes.replace(t.Context()), failure)
	require.Equal(t, 1, created)
	require.NoError(t, passes.close(), "quiescent cleanup can be retried")
}

func TestTapVoIPCapturePassInstallsFreshCallLifetime(t *testing.T) {
	local := source.NewLocalSource(source.LocalSourceConfig{Interfaces: []string{"left"}, ProcessorID: "tap-pass-test"})
	t.Cleanup(local.Stop)
	pc := voipprocessor.DefaultConfig()
	pc.ApplicationFilter = tapAdmissionFilter{}
	pc.NeedFilterIDs = true
	stream := voip.WithSIPRetention(*voip.DefaultConfig())
	require.NoError(t, local.SetSIPRetention(stream.SIPRetention))
	passes := &tapCapturePasses{lifetime: t.Context(), factory: func(ctx context.Context) (tapCapturePass, error) {
		return newTapVoIPCapturePass(ctx, local, pc, stream, 1, nil, 0, []string{"left"}, tapVoIPSourcePolicy{})
	}}
	t.Cleanup(func() { require.NoError(t, passes.close()) })
	message := []byte("INVITE sip:b@example.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKsame\r\nFrom: <sip:a@example.invalid>;tag=a\r\nTo: <sip:b@example.invalid>\r\nCall-ID: same-call\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	require.NoError(t, passes.replace(t.Context()))
	first := local.GetVoIPProcessor()
	result := first.ProcessPacketInfo(tapAdmissionPacket(t, "left", message, false))
	require.NotNil(t, result)
	firstLifetime := result.GetCallLifetime()
	result.Release()
	require.NotZero(t, firstLifetime.Session)
	require.NoError(t, passes.replace(t.Context()))
	second := local.GetVoIPProcessor()
	require.NotSame(t, first, second)
	result = second.ProcessPacketInfo(tapAdmissionPacket(t, "left", message, false))
	require.NotNil(t, result)
	require.NotEqual(t, firstLifetime, result.GetCallLifetime(), "a repeated Call-ID must earn a new pass lifetime")
	result.Release()
}
