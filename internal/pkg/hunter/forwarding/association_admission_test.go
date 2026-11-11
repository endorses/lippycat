//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestAssociationAdmissionDoesNotReplaceContinuingAuthority(t *testing.T) {
	for _, admission := range []string{"observed", "generic"} {
		for _, outcome := range []string{"expired before admission", "analysis expired", "no owners", "empty owner", "authority withdrawn", "capture expired", "signed evidence expired"} {
			t.Run(admission+"/"+outcome, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				associated, authority, captureAllowed, signedValid := true, true, true, true
				accepted := 0
				stats := &flowStats{}
				cfg := Config{BatchSize: 10, CaptureAllowed: func(time.Time) bool { return captureAllowed }, ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return signedValid }, BatchSink: func(batch *pipeline.PacketBatch) error {
					accepted += len(batch.Packets)
					for _, packet := range batch.Packets {
						require.Nil(t, packet.CurrentCaptureAssociation)
						require.Nil(t, packet.CurrentCaptureSelection)
					}
					return nil
				}}
				if outcome == "capture expired" {
					cfg.RequireCaptureProvenance = true
				}
				m := New(cfg, stats, nil, ctx, nil)
				t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
				env := &pipeline.PacketEnvelope{Data: []byte{1}, LocalSelection: &pipeline.LocalSelectionProof{Owners: []pipeline.SelectionTokenSet{{"original": [32]byte{1}}}}}
				if outcome == "no owners" {
					env.LocalSelection = nil
				}
				if outcome == "empty owner" {
					env.LocalSelection.Owners = []pipeline.SelectionTokenSet{{}}
				}
				if outcome == "signed evidence expired" {
					env.CaptureSelectionProof = []byte("original-signed-proof")
				}
				if outcome == "capture expired" {
					env.Source.CapturePolicyGeneration = m.captureGeneration
				}
				env.CurrentCaptureAssociation = func() bool { return associated }
				env.CurrentCaptureSelection = func() bool { return authority }
				if outcome == "expired before admission" {
					associated = false
				}
				if admission == "observed" {
					_, err := m.AddObservedPacket(env)
					if outcome == "expired before admission" {
						require.ErrorIs(t, err, ErrCaptureProvenance)
					} else {
						require.NoError(t, err)
					}
				} else {
					require.False(t, m.AddPacketToBatch(env))
				}
				associated = false
				if outcome == "authority withdrawn" {
					authority = false
				}
				if outcome == "capture expired" {
					captureAllowed = false
				}
				if outcome == "signed evidence expired" {
					signedValid = false
				}
				m.SendBatch()
				if outcome == "analysis expired" {
					require.Equal(t, 1, accepted)
				} else {
					require.Zero(t, accepted)
					require.EqualValues(t, 1, stats.dropped.Load())
				}
			})
		}
	}
}
