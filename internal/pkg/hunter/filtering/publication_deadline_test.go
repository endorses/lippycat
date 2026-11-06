//go:build hunter || all

package filtering

import (
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type deadlineCaptureOwner struct {
	recoveryCaptureOwner
	publications int
}

func (o *deadlineCaptureOwner) PublishCapturePolicy(filters []*management.Filter, publish func() error) error {
	o.publications++
	return o.recoveryCaptureOwner.PublishCapturePolicy(filters, publish)
}

func failedPublishedLease(t *testing.T) (*captureLeaseFixture, *deadlineCaptureOwner, *management.SignedPolicySnapshot) {
	t.Helper()
	f := newCaptureLeaseFixture(t)
	owner := &deadlineCaptureOwner{}
	f.manager.captureRestarter = owner
	f.manager.SetApplicationFilterUpdater(&preparedTestUpdater{})
	first := f.sign(t, 1, true)
	f.install(t, first)
	next := proto.Clone(first.Snapshot).(*management.PolicySnapshot)
	next.Revision = 2
	next.Filters[0].Pattern = "tcp"
	signed, err := f.manager.sharedPolicy.state.Verifier().SignSnapshot(f.signer, next)
	require.NoError(t, err)
	owner.after = errors.New("source installation failed")
	require.ErrorIs(t, f.manager.InitializePolicy(t.Context(), snapshotConnection{snapshot: signed}), owner.after)
	require.False(t, f.manager.CaptureAllowed(time.Now()))
	lease := &f.manager.sharedPolicy.lease
	lease.mu.Lock()
	require.True(t, lease.installationFault)
	require.False(t, lease.fault, "installation failure must not fabricate a clock/authority fault")
	lease.mu.Unlock()
	return f, owner, signed
}

func TestSignedCaptureRetryDoesNotExtendMonotonicLease(t *testing.T) {
	f, owner, signed := failedPublishedLease(t)
	lease := &f.manager.sharedPolicy.lease
	// A stricter existing monotonic deadline models previously consumed lease
	// duration independently of a later wall-clock-to-monotonic reconstruction.
	deadline := time.Now().Add(10 * time.Second)
	lease.mu.Lock()
	lease.deadline = deadline
	lease.mu.Unlock()
	owner.after = nil
	f.install(t, signed)
	lease.mu.Lock()
	require.Equal(t, deadline, lease.deadline)
	require.False(t, lease.installationFault)
	require.False(t, lease.fault)
	lease.mu.Unlock()
	require.True(t, f.manager.CaptureAllowed(time.Now()))
	require.False(t, f.manager.CaptureAllowed(deadline), "the same signed revision cannot renew consumed monotonic authority")
}

func TestSignedCaptureRetryCannotReviveExpiredMonotonicLease(t *testing.T) {
	f, owner, signed := failedPublishedLease(t)
	lease := &f.manager.sharedPolicy.lease
	deadline := time.Now().Add(-time.Second)
	lease.mu.Lock()
	lease.deadline = deadline
	lease.mu.Unlock()
	owner.after = nil
	publications := owner.publications
	err := f.manager.InitializePolicy(t.Context(), snapshotConnection{snapshot: signed})
	require.ErrorContains(t, err, "expired capture lease requires a fresh signed capture revision")
	require.Equal(t, publications, owner.publications, "expired retry must not invoke source publication or activation")
	require.False(t, owner.active, "expired authority must not reach the source publication callback")
	lease.mu.Lock()
	require.Equal(t, deadline, lease.deadline)
	lease.mu.Unlock()
	require.False(t, f.manager.CaptureAllowed(time.Now()))
	f.install(t, f.sign(t, 3, true))
	require.True(t, f.manager.CaptureAllowed(time.Now()), "a higher authenticated revision can grant a fresh finite lease")
}

func TestSignedCaptureRetryCannotClearActualClockRollback(t *testing.T) {
	f, owner, signed := failedPublishedLease(t)
	lease := &f.manager.sharedPolicy.lease
	lease.mu.Lock()
	lease.lastWall = time.Now().Add(time.Hour).UnixNano()
	lease.mu.Unlock()
	owner.after = nil
	err := f.manager.InitializePolicy(t.Context(), snapshotConnection{snapshot: signed})
	require.ErrorContains(t, err, "fresh signed capture revision")
	lease.mu.Lock()
	require.True(t, lease.fault, "a real rollback must remain a sticky authority fault")
	lease.mu.Unlock()
	require.False(t, f.manager.CaptureAllowed(time.Now()))
	require.False(t, f.manager.CaptureSelectionAllowed([]string{signed.Snapshot.Filters[0].Id}))
	f.install(t, f.sign(t, 3, true))
	require.True(t, f.manager.CaptureAllowed(time.Now()), "a fresh authenticated revision can establish new authority")
}
