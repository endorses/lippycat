package eventanalysis

import (
	"context"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/stretchr/testify/require"
)

func TestSourceNamespaceProducerSessionFallback(t *testing.T) {
	source := Source{NodeID: "node", CaptureSource: "input", ProducerSessionID: "first"}
	first, err := sourceNamespace(source)
	require.NoError(t, err)
	key, err := sourceReassemblyKey(source)
	require.NoError(t, err)
	require.Equal(t, "first", key.observationScope.ProducerSessionID())
	source.ProducerSessionID = "second"
	second, err := sourceNamespace(source)
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	source.ProducerSessionID = ""
	key, err = sourceReassemblyKey(source)
	require.NoError(t, err)
	require.Empty(t, key.observationScope.ProducerSessionID(), "node and capture identity must not manufacture a producer session")

	// A typed supplied session and known-zero observation domain retain their
	// authority over scalar fallbacks without losing unrelated captured facts.
	source.ObservationScope, err = observationscope.New(observationscope.Facts{ProducerSessionID: "captured", ObservationDomainKnown: true})
	require.NoError(t, err)
	source.ProducerSessionID = "first"
	first, err = sourceNamespace(source)
	require.NoError(t, err)
	source.ProducerSessionID = "second"
	second, err = sourceNamespace(source)
	require.NoError(t, err)
	require.Equal(t, first, second)
	key, err = sourceReassemblyKey(source)
	require.NoError(t, err)
	require.Equal(t, "captured", key.observationScope.ProducerSessionID())
	domain, known := key.observationScope.ObservationDomain()
	require.True(t, known)
	require.Zero(t, domain)

	for _, invalid := range []string{strings.Repeat("a", observationscope.MaxIdentifierBytes+1), string([]byte{0xff})} {
		source.ProducerSessionID = invalid
		_, err := sourceNamespace(source)
		require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	}
}

func TestNativeEnvelopeProducerSessionFallback(t *testing.T) {
	packets, err := eventfixture.NetworkMessages()
	require.NoError(t, err)
	for _, tc := range []struct {
		name, requestSession, replySession, override string
		unique                                       bool
	}{
		{"same explicit session", "first", "first", "", true},
		{"changed explicit session", "first", "second", "", false},
		{"absent remains legacy", "", "", "", true},
		{"caller override retained", "first", "second", "caller", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, d, sink := testRuntime(t, 64)
			t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
			source := Source{NodeID: "node", CaptureSource: "fixture", ProducerSessionID: tc.override}
			for i, session := range []string{tc.requestSession, tc.replySession} {
				e := captureadapter.FromPacketInfo(packets[3+i], pipeline.SourceLiveCapture)
				e.Source.ProducerSessionID = session
				require.NoError(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{e}))
			}
			require.NoError(t, d.Flush(context.Background()))
			sink.mu.Lock()
			defer sink.mu.Unlock()
			replies := 0
			for _, event := range sink.events {
				if reply, ok := event.(events.NTPEvent); ok && reply.Mode == 4 {
					replies++
					if tc.unique {
						require.Equal(t, events.AssociationUnique, reply.Association)
					} else {
						require.NotEqual(t, events.AssociationUnique, reply.Association)
						require.Empty(t, reply.AssociationID)
					}
				}
			}
			require.Equal(t, 1, replies)
		})
	}
}
