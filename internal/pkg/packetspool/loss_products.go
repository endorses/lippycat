package packetspool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

// Every V1 field is written, including explicit measured zero and false.
// A partial block cannot silently replace a missing count or sticky flag with
// a Go zero value. An absent block is handled separately as a legacy store.
func (p *lossProductCheckpoint) UnmarshalJSON(raw []byte) error {
	type wire lossProductCheckpoint
	var decoded wire
	if err := decodeJSON(raw, &decoded); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for _, name := range []string{"Version", "UnmeasuredRecords", "Oversized", "Exhausted", "Expired", "Purged", "OversizedSaturated", "ExhaustedSaturated", "ExpiredSaturated", "PurgedSaturated"} {
		value := fields[name]
		if value == nil || bytes.Equal(value, []byte("null")) {
			return errors.New("incomplete packet spool loss-product checkpoint")
		}
	}
	*p = lossProductCheckpoint(decoded)
	return nil
}

func (p *lossProductCheckpoint) valid(lossVersion uint64) bool {
	// Activation requires at least one measured lost batch, even when that
	// batch contained zero packets. Historical records cannot become measured.
	return p.Version == 1 && p.UnmeasuredRecords < lossVersion &&
		(!p.OversizedSaturated || p.Oversized == math.MaxUint64) &&
		(!p.ExhaustedSaturated || p.Exhausted == math.MaxUint64) &&
		(!p.ExpiredSaturated || p.Expired == math.MaxUint64) &&
		(!p.PurgedSaturated || p.Purged == math.MaxUint64)
}

// recordProductLoss mutates only the proposed checkpoint, before LossVersion
// advances. A failed commit cannot advance diagnostics ahead of custody.
func (s *state) recordProductLoss(reason string, products uint64) error {
	if s.LossProducts == nil {
		s.LossProducts = &lossProductCheckpoint{Version: 1,
			LossProductCounters: LossProductCounters{UnmeasuredRecords: s.LossVersion},
		}
	}
	p := s.LossProducts
	var total *uint64
	var saturated *bool
	switch reason {
	case "record_too_large":
		total, saturated = &p.Oversized, &p.OversizedSaturated
	case "exhausted":
		total, saturated = &p.Exhausted, &p.ExhaustedSaturated
	case "expired":
		total, saturated = &p.Expired, &p.ExpiredSaturated
	case "purged":
		total, saturated = &p.Purged, &p.PurgedSaturated
	default:
		return fmt.Errorf("unknown packet spool loss reason %q", reason)
	}
	next, overflow := counterutil.Sum(*total, products)
	*total = next
	*saturated = *saturated || overflow
	return nil
}
