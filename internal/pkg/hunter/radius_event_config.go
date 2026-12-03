//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

func normalizeRADIUSEventSelection(c Config) (Config, error) {
	if !c.RADIUSOnly || c.ForwardMode != "events" {
		return c, nil
	}
	if c.RADIUSMatcher != nil {
		matcher, ok := c.RADIUSMatcher.(interface{ RADIUSEventSelectionDigest() [32]byte })
		if !ok {
			return c, errors.New("dedicated RADIUS event matcher has no stable selection digest")
		}
		c.radiusMatchDigest = matcher.RADIUSEventSelectionDigest()
	}
	c.RADIUSPorts = append([]uint16{1812, 1813}, c.RADIUSPorts...)
	slices.Sort(c.RADIUSPorts)
	c.RADIUSPorts = slices.Compact(c.RADIUSPorts)
	if c.RADIUSScope.OperatorScope == "" {
		c.RADIUSScope.OperatorScope = "local"
	}
	if c.RADIUSScope.ProfileRevision == "" {
		c.RADIUSScope.ProfileRevision = "unconfigured"
	}
	return c, nil
}

func (h *Hunter) radiusEventAnalysisFingerprint(base string) string {
	c := &h.config
	if !c.RADIUSOnly || c.ForwardMode != "events" {
		return base
	}
	// Capture epochs and callbacks belong to a running owner. Only effective
	// selection and association settings follow retained events across restart.
	correlation := c.RADIUSCorrelation
	profile := struct {
		Base, NoFilterPolicy                                       string
		OperatorScope, ProfileRevision, SourceFallback, CaptureBPF []byte
		Ports                                                      []uint16
		HasMatcher                                                 bool
		MatcherDigest                                              [32]byte
		Lifetime, QuietGuard, CleanupInterval                      time.Duration
		MaxCandidates, MaxPerKey, MaxSuppressionKeys               int
		CandidateBytes, TotalBytes                                 int64
	}{
		Base: base, OperatorScope: []byte(c.RADIUSScope.OperatorScope), ProfileRevision: []byte(c.RADIUSScope.ProfileRevision), SourceFallback: []byte(c.RADIUSScope.SourceID),
		CaptureBPF: []byte(c.BPFFilter), NoFilterPolicy: c.NoFilterPolicy, Ports: c.RADIUSPorts,
		HasMatcher: c.RADIUSMatcher != nil, MatcherDigest: c.radiusMatchDigest,
		Lifetime: correlation.Lifetime, QuietGuard: correlation.QuietGuard, CleanupInterval: correlation.CleanupInterval,
		MaxCandidates: correlation.MaxCandidates, MaxPerKey: correlation.MaxPerKey, MaxSuppressionKeys: correlation.MaxSuppressionKeys,
		CandidateBytes: correlation.CandidateBytes, TotalBytes: correlation.TotalBytes,
	}
	encoded, err := json.Marshal(profile)
	if err != nil {
		panic("cannot encode RADIUS event selection configuration")
	}
	sum := sha256.Sum256(encoded)
	return "radius-capture-selection-v1:" + hex.EncodeToString(sum[:])
}
