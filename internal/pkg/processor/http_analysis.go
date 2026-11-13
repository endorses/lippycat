//go:build processor || tap || all

package processor

import (
	"fmt"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
)

// normalizeHTTPAnalysis detaches the profile before any processor resource can
// open. The selector is an immutable composition-owned capability, not mutable
// configuration that the processor can copy. Nil preserves general analysis.
func normalizeHTTPAnalysis(input *eventanalysis.HTTPConfig) (*eventanalysis.HTTPConfig, error) {
	if err := input.Validate(); err != nil {
		return nil, fmt.Errorf("HTTP analysis configuration: %w", err)
	}
	if input == nil {
		return nil, nil
	}
	owned := *input
	owned.Ports = slices.Clone(input.Ports)
	slices.Sort(owned.Ports)
	owned.Ports = slices.Compact(owned.Ports)
	return &owned, nil
}
