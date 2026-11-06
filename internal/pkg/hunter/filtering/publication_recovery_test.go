//go:build hunter || all

package filtering

import (
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type recoveryCaptureOwner struct {
	recordingRestarter
	before, after error
	active        bool
}

func (r *recoveryCaptureOwner) CaptureActive() bool { return r.active }
func (r *recoveryCaptureOwner) PublishCapturePolicy(filters []*management.Filter, publish func() error) error {
	r.active = false
	if r.before != nil {
		return r.before
	}
	if err := publish(); err != nil {
		return err
	}
	if r.after != nil {
		return r.after
	}
	r.active = true
	return nil
}

func TestSignedDesiredCommitAndApplicationPublicationHaveDistinctOutcomes(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "source_rejects_before_application", true: "source_fails_after_application"}[published], func(t *testing.T) {
			f := newCaptureLeaseFixture(t)
			capture := &recoveryCaptureOwner{}
			f.manager.captureRestarter = capture
			updater := &preparedTestUpdater{}
			f.manager.SetApplicationFilterUpdater(updater)
			first := f.sign(t, 1, true)
			f.install(t, first)
			candidate := proto.Clone(first.Snapshot).(*management.PolicySnapshot)
			candidate.Revision = 2
			candidate.Filters[0].Pattern = "tcp"
			next, err := f.manager.sharedPolicy.state.Verifier().SignSnapshot(f.signer, candidate)
			require.NoError(t, err)
			cause := errors.New("native source setup refused")
			if published {
				capture.after = cause
			} else {
				capture.before = cause
			}
			err = f.manager.InitializePolicy(t.Context(), snapshotConnection{snapshot: next})
			require.ErrorIs(t, err, cause)
			require.Equal(t, securestore.Committed, securestore.OutcomeOf(err), "signed desired state persists before installation")
			require.Equal(t, published, sharedfilter.IsPolicyPublished(err), "durable desired commitment is distinct from application publication")
			require.True(t, proto.Equal(next, f.manager.sharedPolicy.state.Latest()))
			require.False(t, f.manager.sharedPolicy.state.Ready())
			require.False(t, f.manager.CaptureAllowed(time.Now()))
			if published {
				require.Len(t, f.manager.GetFilters(), 1)
				require.True(t, proto.Equal(next.Snapshot.Filters[0], f.manager.GetFilters()[0]))
				require.Equal(t, 1, updater.tokens[1].commits)
			} else {
				require.Len(t, f.manager.GetFilters(), 1)
				require.True(t, proto.Equal(first.Snapshot.Filters[0], f.manager.GetFilters()[0]))
				require.Zero(t, updater.tokens[1].commits)
			}
			capture.before, capture.after = nil, nil
			f.install(t, next)
			require.True(t, f.manager.sharedPolicy.state.Ready())
			require.True(t, f.manager.CaptureAllowed(time.Now()))
			require.Len(t, f.manager.GetFilters(), 1)
			require.True(t, proto.Equal(next.Snapshot.Filters[0], f.manager.GetFilters()[0]))
			if published {
				require.Zero(t, updater.tokens[2].commits, "same durable revision repairs capture without replacing the published application generation")
			} else {
				require.Equal(t, 1, updater.tokens[2].commits)
			}
		})
	}
}
