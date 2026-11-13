//go:build processor || tap || all

package processor

import (
	"fmt"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
)

func normalizeSMTPAnalysis(input *eventanalysis.SMTPConfig) (*eventanalysis.SMTPConfig, error) {
	if err := input.Validate(); err != nil {
		return nil, fmt.Errorf("SMTP analysis configuration: %w", err)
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
