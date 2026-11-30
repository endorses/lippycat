package streamregistration

import (
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestImmediateHopRequiresMatchingProductAndConfirmation(t *testing.T) {
	for _, product := range []Product{Packet, Event} {
		t.Run(string(product), func(t *testing.T) {
			other := Packet
			if product == Packet {
				other = Event
			}
			v, generation, err := product.Negotiate(Version, true)
			require.NoError(t, err)
			require.NoError(t, product.ValidateSelection(v, generation, true))

			// Use identical bytes in the other product's header to test the
			// metadata namespace independently of random generation.
			ctx := metadata.AppendToOutgoingContext(t.Context(), "x-trace", "hop")
			wrong := other.WithGeneration(ctx, generation)
			md, _ := metadata.FromOutgoingContext(wrong)
			incoming := metadata.NewIncomingContext(t.Context(), md)
			require.Equal(t, codes.Aborted, status.Code(product.ValidateOpen(incoming, generation)))
			require.Empty(t, product.Confirmation(incoming))
			current := product.WithGeneration(ctx, generation)
			require.Error(t, product.VerifyConfirmation(current, other.Confirmation(incoming)))

			md, _ = metadata.FromOutgoingContext(current)
			incoming = metadata.NewIncomingContext(t.Context(), md)
			require.NoError(t, product.ValidateOpen(incoming, generation))
			require.NoError(t, product.VerifyConfirmation(current, product.Confirmation(incoming)))
			md, _ = metadata.FromOutgoingContext(product.WithGeneration(current, nil))
			require.Equal(t, metadata.Pairs("x-trace", "hop"), md)

			require.Error(t, product.ValidateSelection(v, generation, false))
			require.Error(t, product.ValidateSelection(0, generation, true))
			require.Error(t, product.ValidateSelection(v, generation[:len(generation)-1], true))
			require.Error(t, product.ValidateSelection(v+1, generation, true))
			_, _, err = product.Negotiate(v+1, true)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			unselected, token, err := product.Negotiate(v, false)
			require.NoError(t, err)
			require.Zero(t, unselected)
			require.Empty(t, token)
		})
	}
}
