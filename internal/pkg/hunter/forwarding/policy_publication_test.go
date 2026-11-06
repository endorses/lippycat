//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
)

func TestCapturePolicyFailureNeverRestoresPossiblyMutatedGeneration(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy_unclassified", true: "published"}[published], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			manager := New(Config{InitialCapturePolicy: []byte("old"), RequireCaptureProvenance: true, CaptureAllowed: func(time.Time) bool { return true }}, &flowStats{}, nil, ctx, nil)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			previous := manager.captureGeneration
			info := sipPacketInfo(t)
			capture.StampCapturePolicy(info.Packet, previous)
			cause := errors.New("installation failed")
			err := manager.ApplyCapturePolicy([]byte("new"), func() error {
				if published {
					return &sharedfilter.PolicyPublicationError{Err: cause}
				}
				return cause
			})
			require.ErrorIs(t, err, cause)
			require.NotEqual(t, previous, manager.captureGeneration, "legacy callbacks may mutate before returning an untyped error")
			_, err = manager.AddObservedPacket(convertPacket(info, nil))
			require.ErrorIs(t, err, ErrCaptureProvenance)
			if published {
				require.Equal(t, []byte("new"), manager.capturePolicy)
				require.True(t, manager.processingClosed())
				require.ErrorIs(t, manager.WithCaptureBoundary(func() error { t.Fatal("published failure admitted new work"); return nil }), ErrCaptureProvenance)
			} else {
				require.Equal(t, []byte("old"), manager.capturePolicy)
			}
		})
	}
}

func TestSelectionPolicyPublishedFailureFencesUnleasedProducer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager := New(Config{}, &flowStats{}, nil, ctx, nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	cause := errors.New("continuation failed")
	require.ErrorIs(t, manager.ApplySelectionPolicy(func() error { return &sharedfilter.PolicyPublicationError{Err: cause} }), cause)
	require.True(t, manager.processingClosed())
}
