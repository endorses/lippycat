//go:build processor || tap || all

package processor

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestNativeRADIUSWireAnnotationKeepsExactLocalObservation(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   time.Time
		wire bool
	}{
		{"in range", time.Unix(100, 7), true},
		{"wide", time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), false},
		{"Go zero", time.Time{}, false},
		{"Unix epoch", time.Unix(0, 0), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newRadiusFileProcessor(t)
			batch, raw := radiusFileBatch(t, 0, tc.at, &tc.at, false, "plain", "physical-pass", "reader")
			require.NoError(t, p.normalizeRADIUSBatch(batch, raw))
			observation := batch.Envelopes[0].RADIUS
			require.NotNil(t, observation)
			batch.Envelopes[0].Source.Kind = pipeline.SourcePCAPReplay
			carriers, err := nativeEventCarriers(batch, true)
			require.NoError(t, err)
			p.normalizeNativeRADIUS(batch, carriers)
			require.Same(t, observation, batch.Envelopes[0].RADIUS)
			require.True(t, observation.Capture.Timestamp.Equal(tc.at))
			require.True(t, observation.Association.RequestFirstSeen.Equal(tc.at))
			require.Equal(t, tc.wire, carriers[0].Radius != nil)
			require.Equal(t, tc.wire, batch.Envelopes[0].RADIUSValidationError == nil)
		})
	}
}
