package sipflow

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestDetachedPublicationKeepsBoundedPrefixAndTerminalAuthority(t *testing.T) {
	type captureOwnerKey struct{}
	selection := newMemorySelections()
	registry := &recordingRegistry{}
	o, err := New(Config{SelectionStore: selection, Registry: registry})
	require.NoError(t, err)
	var methods []string
	require.NoError(t, o.RegisterSink("native", sinkFunc(func(ctx context.Context, input SinkInput) pipeline.Result {
		require.Equal(t, "raw observation", ctx.Value(captureOwnerKey{}))
		require.True(t, selection.Selected(input.Result.CallID), "terminal authority lasts until the output settles")
		require.Empty(t, registry.completed)
		methods = append(methods, input.Result.Method)
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	}), 2))
	require.NoError(t, o.Start(t.Context()))
	t.Cleanup(o.Close)
	require.NoError(t, o.EnableDetachedPublication())
	for _, method := range []string{"INVITE", "BYE", "OPTIONS"} {
		callID := "selected"
		if method == "OPTIONS" {
			callID = "beyond-capacity"
		}
		result := o.Process(Message{Payload: sipMessage(method+" sip:b SIP/2.0", callID, "CSeq: 2 "+method+"\r\n")})
		if method == "OPTIONS" {
			require.ErrorIs(t, result.Sinks["native"].Err, ErrDetachedQueueFull)
		} else {
			require.Equal(t, pipeline.OutcomeAccepted, result.Sinks["native"].Outcome)
		}
	}
	require.True(t, selection.Selected("selected"))
	require.Empty(t, methods, "parser dispatch cannot invoke the detached sink")
	require.ErrorIs(t, o.Drain(t.Context()), ErrDetachedDrainRequired)
	ctx := context.WithValue(t.Context(), captureOwnerKey{}, "raw observation")
	require.ErrorIs(t, o.DrainDetached(ctx), ErrDetachedQueueFull)
	require.Equal(t, []string{"INVITE", "BYE"}, methods)
	require.Equal(t, []string{"selected"}, registry.completed)
	require.False(t, selection.Selected("selected"))
	require.ErrorIs(t, o.DrainDetached(ctx), ErrDetachedQueueFull, "bounded failure survives an empty later drain")
	require.EqualValues(t, 2, o.Stats()["native"].Accepted)
	require.EqualValues(t, 1, o.Stats()["native"].QueueFull)
}

func TestDetachedPublicationCancelsAndClosesPendingWork(t *testing.T) {
	selection := newMemorySelections()
	o, err := New(Config{SelectionStore: selection})
	require.NoError(t, err)
	var forwarded int
	require.NoError(t, o.RegisterSink("native", sinkFunc(func(context.Context, SinkInput) pipeline.Result {
		forwarded++
		return pipeline.Result{Outcome: pipeline.OutcomeAccepted}
	}), 1))
	require.NoError(t, o.Start(t.Context()))
	t.Cleanup(o.Close)
	require.NoError(t, o.EnableDetachedPublication())
	require.Equal(t, pipeline.OutcomeAccepted, o.Process(Message{Payload: sipMessage("BYE sip:b SIP/2.0", "terminal", "CSeq: 2 BYE\r\n")}).Sinks["native"].Outcome)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, o.DrainDetached(ctx), context.Canceled)
	require.True(t, selection.Selected("terminal"), "cancellation preserves accepted work for the owner to settle")
	o.Close()
	require.Zero(t, forwarded)
	require.False(t, selection.Selected("terminal"))
	require.EqualValues(t, 1, o.Stats()["native"].ShutdownDrops)
}
