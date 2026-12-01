package sipflow

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

type countedSinkAttachment struct {
	name     string
	released chan<- string
}

func (a countedSinkAttachment) RetainForSIPSink() (any, func(), error) {
	return a.name, func() { a.released <- a.name }, nil
}

func TestSinkAttachmentRetiresOnQueueRefusalAndCanceledDelivery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	o, err := New(Config{SelectionStore: newMemorySelections()})
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		o.Close()
	})

	started, released := make(chan any, 3), make(chan string, 3)
	require.NoError(t, o.RegisterSink("blocked", sinkFunc(func(ctx context.Context, in SinkInput) pipeline.Result {
		started <- in.Attachment
		<-ctx.Done()
		return pipeline.Result{Outcome: pipeline.OutcomeShutdown}
	}), 1))
	require.NoError(t, o.Start(ctx))

	dispatch := func(name string) pipeline.Result {
		analysis := o.Analyze(Message{Payload: sipMessage("OPTIONS sip:b@example.test SIP/2.0", name, "")})
		analysis.Attachment = countedSinkAttachment{name: name, released: released}
		return o.Dispatch(analysis).Sinks["blocked"]
	}
	require.Equal(t, pipeline.OutcomeAccepted, dispatch("first").Outcome)
	select {
	case attachment := <-started:
		require.Equal(t, "first", attachment)
	case <-ctx.Done():
		t.Fatal("first sink delivery did not start")
	}
	require.Equal(t, pipeline.OutcomeAccepted, dispatch("queued").Outcome)
	refused := dispatch("refused")
	require.Equal(t, pipeline.OutcomeDropped, refused.Outcome)
	require.Equal(t, pipeline.DropQueueFull, refused.DropReason)
	select {
	case name := <-released:
		require.Equal(t, "refused", name)
	case <-ctx.Done():
		t.Fatal("queue refusal did not release its attachment")
	}

	cancel()
	o.Close()
	require.Len(t, released, 2)
	require.Equal(t, "first", <-released)
	require.Equal(t, "queued", <-released)
	require.Empty(t, released)
}
