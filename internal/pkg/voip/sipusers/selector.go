package sipusers

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/filtering"
)

// Selector is an immutable, command-owned set of alternative SIP user patterns.
// An empty or nil selector imposes no local restriction.
type Selector struct{ patterns []parsedPattern }

// NewSelector validates and owns its patterns without changing global users.
func NewSelector(patterns []string) (*Selector, error) {
	selector := &Selector{patterns: make([]parsedPattern, 0, len(patterns))}
	for _, pattern := range patterns {
		parsed, err := parseConfiguredPattern(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid SIP user selector")
		}
		selector.patterns = append(selector.patterns, parsed)
	}
	return selector, nil
}

// Configured reports whether the selector imposes a local restriction.
func (s *Selector) Configured() bool { return s != nil && len(s.patterns) != 0 }

// MatchHeaders matches the same identity headers as the legacy SIP user filter.
// Missing identities cannot satisfy a positive local pattern, including "*".
func (s *Selector) MatchHeaders(headers map[string]string) bool {
	if !s.Configured() {
		return true
	}
	for _, field := range []string{"from", "to", "p-asserted-identity"} {
		user := extractUserFromSIPURI(headers[field])
		if strings.TrimSpace(user) == "" {
			continue
		}
		for _, pattern := range s.patterns {
			if matchesParsedPattern(pattern, user) {
				return true
			}
		}
	}
	return false
}

func parseConfiguredPattern(input string) (parsedPattern, error) {
	normalized, err := normalizeConfiguredSipPattern(input)
	if err != nil {
		return parsedPattern{}, err
	}
	pattern, kind := filtering.ParsePattern(normalized)
	_, phoneErr := filtering.CanonicalizePhonePattern(input)
	return parsedPattern{original: strings.Clone(input), pattern: strings.Clone(pattern), patternType: kind, phone: phoneErr == nil && input != "*"}, nil
}

func matchesParsedPattern(pattern parsedPattern, value string) bool {
	if pattern.phone {
		value = filtering.NormalizeObservedPhone(value)
		if value == "" {
			return false
		}
	}
	return filtering.Match(value, pattern.pattern, pattern.patternType)
}
