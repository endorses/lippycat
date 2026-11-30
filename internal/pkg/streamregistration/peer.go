package streamregistration

import (
	"context"
	"crypto/subtle"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// ValidatePeer checks the generation before the transport identity. A stale
// generation has no authority to determine whether another leaf was registered.
func (p Product) ValidatePeer(ctx context.Context, generation, registeredLeaf, peerLeaf []byte) error {
	if err := p.ValidateOpen(ctx, generation); err != nil {
		return err
	}
	if len(generation) > 0 && len(registeredLeaf) > 0 && subtle.ConstantTimeCompare(registeredLeaf, peerLeaf) != 1 {
		return status.Errorf(codes.PermissionDenied, "%s stream peer differs from registered peer", p)
	}
	return nil
}

// Retired keeps legacy admission statuses and asks a versioned sender to
// reconnect and register again, including after a replacement in another mode.
func (p Product) Retired(ctx context.Context, legacyCode codes.Code, reason string) error {
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if p.Presented(ctx) {
		return status.Errorf(codes.Aborted, "%s stream registration is no longer current", p)
	}
	return status.Error(legacyCode, reason)
}
