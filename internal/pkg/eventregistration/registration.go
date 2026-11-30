// Package eventregistration binds an event RPC to its immediate registration.
package eventregistration

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const Version = streamregistration.Version
const GenerationSize = streamregistration.GenerationSize

func Negotiate(offered uint32, selected bool) (uint32, []byte, error) {
	return streamregistration.Event.Negotiate(offered, selected)
}

func ValidateSelection(version uint32, generation []byte, selected bool) error {
	return streamregistration.Event.ValidateSelection(version, generation, selected)
}

func WithGeneration(ctx context.Context, generation []byte) context.Context {
	return streamregistration.Event.WithGeneration(ctx, generation)
}

func ValidateOpen(ctx context.Context, expected []byte) error {
	return streamregistration.Event.ValidateOpen(ctx, expected)
}

func Confirmation(ctx context.Context) metadata.MD { return streamregistration.Event.Confirmation(ctx) }

// Unavailable treats a delayed Open made for an earlier registration as a
// reconnect condition. PermissionDenied on a verified destination can instead
// persistently block further attempts, even after a successful re-registration.
func Unavailable(ctx context.Context) error {
	if streamregistration.Event.Presented(ctx) {
		return status.Error(codes.Aborted, "event stream registration is no longer current")
	}
	return status.Error(codes.PermissionDenied, "event stream requires a registered event sender")
}

// VerifyAcceptance rules out silent legacy acceptance on a different RPC peer.
func VerifyAcceptance(ctx context.Context, stream any) error {
	if !streamregistration.Event.Required(ctx) {
		return nil
	}
	h, ok := stream.(interface{ Header() (metadata.MD, error) })
	if !ok {
		return errors.New("event stream registration confirmation unavailable")
	}
	return streamregistration.Event.VerifyStream(ctx, h)
}
