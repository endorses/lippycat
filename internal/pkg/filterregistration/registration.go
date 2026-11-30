// Package filterregistration binds a direct filter subscription to its hunter registration.
package filterregistration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	Version         uint32 = 1
	GenerationSize         = 32
	confirmationKey        = "lippycat-filter-subscription-version"
)

func Negotiate(offer uint32) (uint32, []byte, error) {
	switch offer {
	case 0:
		return 0, nil, nil
	case Version:
		generation := make([]byte, GenerationSize)
		if _, err := rand.Read(generation); err != nil {
			return 0, nil, status.Error(codes.Internal, "generate filter subscription identity")
		}
		return Version, generation, nil
	default:
		return 0, nil, status.Error(codes.InvalidArgument, "unsupported filter subscription version")
	}
}

func ValidateSelection(version uint32, generation []byte) error {
	if version == 0 && len(generation) == 0 || version == Version && len(generation) == GenerationSize {
		return nil
	}
	return errors.New("invalid filter subscription registration selection")
}

func ValidateRequest(present, expected []byte) error {
	if len(present) == 0 && len(expected) == 0 {
		return nil
	}
	if len(present) != GenerationSize || subtle.ConstantTimeCompare(present, expected) != 1 {
		return status.Error(codes.Aborted, "filter subscription registration is no longer current")
	}
	return nil
}

type generationKey struct{}

// WithGeneration carries the selection to the direct subscription worker.
// The worker copies it into FilterRequest. It is never general RPC metadata.
func WithGeneration(ctx context.Context, generation []byte) context.Context {
	return context.WithValue(ctx, generationKey{}, bytes.Clone(generation))
}

func Generation(ctx context.Context) []byte {
	generation, _ := ctx.Value(generationKey{}).([]byte)
	return bytes.Clone(generation)
}

func Confirmation() metadata.MD {
	return metadata.Pairs(confirmationKey, "1")
}

func VerifyConfirmation(headers metadata.MD) error {
	versions := headers.Get(confirmationKey)
	if len(versions) == 1 && versions[0] == "1" {
		return nil
	}
	return errors.New("filter subscription registration confirmation missing or unsupported")
}
