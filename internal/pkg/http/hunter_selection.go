//go:build cli || hunter || tap || all

package http

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// ErrHTTPSelectionRejected distinguishes withdrawn selection from packet loss.
var ErrHTTPSelectionRejected = errors.New("HTTP retained selection rejected")

// HTTPSelectionSnapshot is immutable process-local selecting evidence. Bytes
// accounts its owned logical representation. Intersect is a pure bounded
// operation: it must neither consult mutable policy nor retain its arguments.
// Its result must fit within the smaller input's Bytes representation, allowing
// owners to reserve an intersection budget before allocation without reserving
// an entire configured session envelope.
type HTTPSelectionSnapshot interface {
	Bytes() int
	Intersect(HTTPSelectionSnapshot, int) (HTTPSelectionSnapshot, error)
}

// HTTPSelectionProvider freezes policy before raw retention and selects typed
// completed metadata against that evidence. The common snapshot contains only
// predicate lifetimes present throughout the retained contributions.
type HTTPSelectionProvider interface {
	SnapshotHTTPSelection(capture.PacketInfo, int) (HTTPSelectionSnapshot, error)
	SelectHTTPContribution(HTTPSelectionSnapshot, HTTPSelectionSnapshot, *types.HTTPMetadata) (HTTPSelectedContribution, error)
}

// HTTPSnapshotSelectionBudgetProvider preflights snapshot allocation without
// allocating or retaining packet/policy state. A later policy update may cause
// SnapshotHTTPSelection to refuse the reserved bound; it must never exceed it.
// Providers without this capability receive a conservative available envelope.
type HTTPSnapshotSelectionBudgetProvider interface {
	HTTPSnapshotSelectionBudget(capture.PacketInfo, int) (int, error)
}

// HTTPOriginalSelectionProvider selects an independent original without
// borrowing fields from a completed HTTP transaction. The handler permits this
// path only when no local positive content selector requires unavailable fields.
type HTTPOriginalSelectionProvider interface {
	SelectHTTPOriginal(HTTPSelectionSnapshot) (HTTPSelectedContribution, error)
}

// HTTPOwnerSelection contains the immutable predicate lifetimes common to every
// original contributing to one completed transaction and its completed facts.
// Callers retain both inputs until selection returns; providers do not mutate or
// retain them.
type HTTPOwnerSelection struct {
	Common   HTTPSelectionSnapshot
	Metadata *types.HTTPMetadata
}

// HTTPGroupedSelectionProvider selects a whole original against all applicable
// owners. limit bounds the owned logical proof and forwarding closure before
// allocation. Independent packet selection never bypasses local owner filters.
type HTTPGroupedSelectionProvider interface {
	SelectHTTPOriginalOwners(HTTPSelectionSnapshot, []HTTPOwnerSelection, int) (HTTPSelectedContribution, error)
}

// HTTPGroupedSelectionBudgetProvider calculates a no-allocation upper bound
// from immutable captured packet evidence. Each owner proof is a subset of the
// packet candidates. The caller reserves the returned bytes before selection.
type HTTPGroupedSelectionBudgetProvider interface {
	HTTPOriginalOwnersBudget(HTTPSelectionSnapshot, int) (int, error)
}

// Forward must carry the supplied local predicate guard through both producer
// acceptance and sealing. A nil Forward represents an ordinary non-match.
type HTTPSelectedContribution struct {
	// Bytes is the logical retained proof/closure charge, excluding caller inputs.
	Bytes   int
	Forward func(capture.PacketInfo, *data.PacketMetadata, func() bool) error
	// ForwardRetained transfers release to producer custody. The producer invokes
	// it exactly once after rejection, sealing or discard, outside its batching
	// lock. Release must not reenter capture-policy mutation.
	ForwardRetained func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
	// ForwardDetached is invoked only by the ordered finite file owner outside
	// native and policy boundaries. The original stays charged through the call.
	ForwardDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
}

// HTTPIndependentSnapshot copies only original-local evidence without inheriting
// completed-message fields. Size must be allocation-free; copies own their data.
type HTTPIndependentSnapshot interface {
	IndependentSnapshotSize() int
	IndependentSnapshot(int) (HTTPSelectionSnapshot, error)
}
