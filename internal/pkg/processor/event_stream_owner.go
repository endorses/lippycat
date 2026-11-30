//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/subtle"
	"slices"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type eventStreamOwner func(context.Context, func() error) error

func (p *Processor) pinEventRegistration(ctx context.Context, open *eventsv1.EventIngressOpen) (eventStreamOwner, <-chan struct{}, error) {
	if p.filterProcessingBlocked() {
		return nil, nil, status.Error(codes.Unavailable, "filter policy is faulted")
	}
	if open == nil {
		return nil, nil, status.Error(codes.InvalidArgument, "event stream open is required")
	}
	peer := lossPeerFingerprint(ctx)
	validate := func(major, revision uint32, kinds []int32, fingerprint, generation []byte) error {
		if err := eventregistration.ValidateOpen(ctx, generation); err != nil {
			return err
		}
		if len(fingerprint) > 0 && subtle.ConstantTimeCompare(peer, fingerprint) != 1 {
			return status.Error(codes.PermissionDenied, "event stream peer differs from registered peer")
		}
		if open.EventApiMajor != major || open.SemanticProfileRevision != revision {
			return status.Error(codes.PermissionDenied, "event stream profile differs from registration")
		}
		for _, kind := range open.EventKinds {
			if !slices.Contains(kinds, int32(kind)) {
				return status.Error(codes.PermissionDenied, "event kind was not registered")
			}
		}
		return nil
	}
	if open.RelayNodeId == "" {
		return p.hunterManager.PinEventRegistration(ctx, open.SourceNodeId, func(c hunter.ForwardingContract) error {
			return validate(c.EventAPIMajor, c.SemanticProfileRevision, c.EventKinds, c.LossReportPeerFingerprint, c.EventStreamGeneration)
		})
	}
	if p.downstreamManager == nil {
		return nil, nil, status.Error(codes.PermissionDenied, "event relay is unavailable")
	}
	return p.downstreamManager.PinEventRegistration(ctx, open.RelayNodeId, func(c downstream.ForwardingContract) error {
		if err := validate(c.EventAPIMajor, c.SemanticProfileRevision, c.EventKinds, c.LossReportPeerFingerprint, c.EventStreamGeneration); err != nil {
			return err
		}
		// Unconfigured ordinary event hierarchies retain negotiated origin
		// forwarding. An explicit map restricts every relayed foreign origin.
		if len(p.config.RelayOrigins) > 0 && open.SourceNodeId != open.RelayNodeId && !slices.Contains(p.config.RelayOrigins[open.RelayNodeId], open.SourceNodeId) {
			return status.Error(codes.PermissionDenied, "event relay is not delegated this origin")
		}
		return nil
	})
}
