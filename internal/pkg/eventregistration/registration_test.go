package eventregistration

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const generationKey = "lippycat-event-stream-generation-bin"
const confirmationKey = "lippycat-event-stream-registration"

type responseHeaders metadata.MD

func (h responseHeaders) Header() (metadata.MD, error) { return metadata.MD(h), nil }

func TestStreamGenerationMetadataIsExclusiveAndPrivate(t *testing.T) {
	version, generation, err := Negotiate(Version, true)
	require.NoError(t, err)
	require.NoError(t, ValidateSelection(version, generation, true))
	prior := metadata.NewOutgoingContext(t.Context(), metadata.Pairs("x-trace", "abc", generationKey, "old"))
	current := WithGeneration(prior, generation)
	md, _ := metadata.FromOutgoingContext(current)
	require.Equal(t, []string{"abc"}, md.Get("x-trace"))
	check := func(values []string) context.Context {
		incoming := md.Copy()
		incoming[generationKey] = values
		return metadata.NewIncomingContext(t.Context(), incoming)
	}
	for _, values := range [][]string{nil, {""}, {string(bytes.Repeat([]byte{2}, GenerationSize))}, {string(generation), string(generation)}} {
		err := ValidateOpen(check(values), generation)
		require.Equal(t, codes.Aborted, status.Code(err))
		require.NotContains(t, err.Error(), string(generation))
	}
	request := check(md.Get(generationKey))
	require.NoError(t, ValidateOpen(request, generation))
	confirmation := Confirmation(request)
	require.Equal(t, metadata.Pairs(confirmationKey, "1"), confirmation)
	require.NoError(t, VerifyAcceptance(current, responseHeaders(confirmation)))
	for _, header := range []metadata.MD{nil, metadata.Pairs(confirmationKey, "2"), metadata.Pairs(confirmationKey, "1", confirmationKey, "1")} {
		require.Error(t, VerifyAcceptance(current, responseHeaders(header)))
	}
	separate := WithGeneration(current, nil)
	stripped, _ := metadata.FromOutgoingContext(separate)
	require.Equal(t, metadata.Pairs("x-trace", "abc"), stripped)
	require.NoError(t, VerifyAcceptance(separate, nil))
	require.NoError(t, VerifyAcceptance(current, responseHeaders(confirmation)))
}
