// Package eventregistration binds an ordinary event RPC to the registration
// that negotiated it. The generation lives only for that registration.
package eventregistration

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	Version         = 1
	GenerationSize  = 32
	generationKey   = "lippycat-event-stream-generation-bin"
	confirmationKey = "lippycat-event-stream-registration"
)

// Negotiate mints a generation only for an event-mode registration.
func Negotiate(offered uint32, events bool) (uint32, []byte, error) {
	if offered != 0 && offered != Version {
		return 0, nil, status.Error(codes.InvalidArgument, "unsupported event stream registration version")
	}
	if offered == 0 || !events {
		return 0, nil, nil
	}
	generation := make([]byte, GenerationSize)
	if _, err := rand.Read(generation); err != nil {
		return 0, nil, status.Error(codes.Internal, "generate event stream registration identity")
	}
	return Version, generation, nil
}

func ValidateSelection(version uint32, generation []byte, events bool) error {
	if version == 0 && len(generation) == 0 || version == Version && events && len(generation) == GenerationSize {
		return nil
	}
	return errors.New("invalid event stream registration selection")
}

func WithGeneration(ctx context.Context, generation []byte) context.Context {
	md, _ := metadata.FromOutgoingContext(ctx)
	// Replace any inherited value so a route cannot borrow a prior identity.
	if md == nil {
		md = metadata.MD{}
	}
	md.Delete(generationKey)
	if len(generation) != 0 {
		md.Set(generationKey, string(generation))
	}
	return metadata.NewOutgoingContext(ctx, md)
}

// Unavailable treats a delayed Open made for an earlier registration as a
// reconnect condition. PermissionDenied on a verified destination can instead
// persistently block further attempts, even after a successful re-registration.
func Unavailable(ctx context.Context) error {
	if len(metadata.ValueFromIncomingContext(ctx, generationKey)) != 0 {
		return status.Error(codes.Aborted, "event stream registration is no longer current")
	}
	return status.Error(codes.PermissionDenied, "event stream requires a registered event sender")
}

// ValidateOpen is called against the exact registration pinned by the receiver.
// An obsolete generation is a reconnect condition, including an old versioned
// Open received after a replacement that has selected the legacy protocol.
func ValidateOpen(ctx context.Context, expected []byte) error {
	values := metadata.ValueFromIncomingContext(ctx, generationKey)
	if len(values) == 0 && len(expected) == 0 {
		return nil
	}
	if len(values) != 1 || len(values[0]) != GenerationSize || subtle.ConstantTimeCompare([]byte(values[0]), expected) != 1 {
		return status.Error(codes.Aborted, "event stream registration is no longer current")
	}
	return nil
}

// Confirmation may accompany the destination headers sent before Open. Only
// an accepted Open proves the receiver also checked the supplied generation.
func Confirmation(ctx context.Context) metadata.MD {
	if len(metadata.ValueFromIncomingContext(ctx, generationKey)) == 0 {
		return nil
	}
	return metadata.Pairs(confirmationKey, "1")
}

// VerifyAcceptance rules out silent legacy acceptance on a different RPC peer.
func VerifyAcceptance(ctx context.Context, stream any) error {
	md, _ := metadata.FromOutgoingContext(ctx)
	if len(md.Get(generationKey)) == 0 {
		return nil
	}
	h, ok := stream.(interface{ Header() (metadata.MD, error) })
	if !ok {
		return errors.New("event stream registration confirmation unavailable")
	}
	headers, err := h.Header()
	if err != nil {
		return err
	}
	selected := headers.Get(confirmationKey)
	if len(selected) != 1 || selected[0] != "1" {
		return errors.New("event stream registration confirmation missing or unsupported")
	}
	return nil
}
