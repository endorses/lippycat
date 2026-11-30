package filterregistration

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestNegotiationAndRequestOwnership(t *testing.T) {
	v, legacy, err := Negotiate(0)
	require.NoError(t, err)
	require.NoError(t, ValidateSelection(v, legacy))
	require.NoError(t, ValidateRequest(nil, legacy))
	_, _, err = Negotiate(Version + 1)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	v, first, err := Negotiate(Version)
	require.NoError(t, err)
	require.Equal(t, Version, v)
	require.Len(t, first, GenerationSize)
	require.NoError(t, ValidateSelection(v, first))
	require.NoError(t, ValidateRequest(first, first))
	_, second, err := Negotiate(Version)
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	require.Error(t, ValidateSelection(0, first))
	require.Error(t, ValidateSelection(Version, nil))
	require.Error(t, ValidateSelection(Version+1, second))
	for _, pair := range [][2][]byte{{first, second}, {nil, second}, {first, nil}, {first[:1], first[:1]}} {
		require.Equal(t, codes.Aborted, status.Code(ValidateRequest(pair[0], pair[1])))
	}
}

func TestGenerationStaysLocalAndConfirmationRequiresOneVersion(t *testing.T) {
	first := bytes.Repeat([]byte{1}, GenerationSize)
	ctx := WithGeneration(t.Context(), first)
	first[0] = 2
	require.Equal(t, byte(1), Generation(ctx)[0])
	Generation(ctx)[0] = 3
	require.Equal(t, byte(1), Generation(ctx)[0])
	require.Empty(t, Generation(WithGeneration(ctx, nil)))
	md, _ := metadata.FromOutgoingContext(ctx)
	require.Empty(t, md)
	require.NoError(t, VerifyConfirmation(Confirmation()))
	for _, invalid := range []metadata.MD{nil, metadata.Pairs(confirmationKey, "0"), metadata.Join(Confirmation(), Confirmation())} {
		require.Error(t, VerifyConfirmation(invalid))
	}
}
