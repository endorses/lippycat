//go:build hunter || all

package filtering

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
)

type initialPublicationOwner struct {
	recordingRestarter
	startup, drained int
	after            error
	beforePublish    func()
}

func (o *initialPublicationOwner) publish(initial bool, publish func() error) error {
	if initial {
		o.startup++
	} else {
		o.drained++
	}
	if o.beforePublish != nil {
		o.beforePublish()
	}
	if err := publish(); err != nil {
		return err
	}
	return o.after
}
func (o *initialPublicationOwner) PublishInitialCapturePolicy(_ []*management.Filter, publish func() error) error {
	return o.publish(true, publish)
}
func (o *initialPublicationOwner) PublishCapturePolicy(_ []*management.Filter, publish func() error) error {
	return o.publish(false, publish)
}

type initialPublicationBoundary struct {
	consumed        bool
	initial, signed int
}

func (b *initialPublicationBoundary) ApplyPolicyChange(func() error) error {
	return errors.New("unexpected replacement boundary")
}
func (b *initialPublicationBoundary) ApplyInitialPolicyChange(startup, drained func() error) error {
	b.initial++
	if b.consumed {
		return drained()
	}
	return startup()
}
func (b *initialPublicationBoundary) ApplyInitialCaptureSnapshot(encoded []byte, startup, drained func() error) error {
	b.signed++
	if len(encoded) == 0 {
		return errors.New("missing signed snapshot")
	}
	if b.consumed {
		return drained()
	}
	return startup()
}

func TestFirstPolicyUsesSelectedStartupOwnershipBeforeApplicationPublication(t *testing.T) {
	for _, signed := range []bool{false, true} {
		for _, consumed := range []bool{false, true} {
			for _, fail := range []bool{false, true} {
				name := "ordinary"
				if signed {
					name = "signed"
				}
				if consumed {
					name += "/consumer"
				} else {
					name += "/startup"
				}
				if fail {
					name += "/native_failure"
				}
				t.Run(name, func(t *testing.T) {
					owner := &initialPublicationOwner{}
					updater := &preparedTestUpdater{}
					boundary := &initialPublicationBoundary{consumed: consumed}
					var m *Manager
					var install func() error
					if signed {
						f := newCaptureLeaseFixture(t)
						m = f.manager
						snapshot := f.sign(t, 1, true)
						install = func() error { return m.InitializePolicy(t.Context(), snapshotConnection{snapshot: snapshot}) }
					} else {
						m = New("edge", owner, noopDisconnectMarker{})
						install = func() error {
							return m.SetInitialFilters([]*management.Filter{{Id: "udp", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}})
						}
					}
					m.captureRestarter = owner
					m.SetApplicationFilterUpdater(updater)
					m.SetPolicyChangeCoordinator(boundary)
					owner.beforePublish = func() {
						require.Len(t, updater.tokens, 1)
						require.Zero(t, updater.tokens[0].commits)
						require.False(t, m.initialApplied)
					}
					if fail {
						owner.after = errors.New("native reopen failed")
					}
					err := install()
					if fail {
						require.ErrorIs(t, err, owner.after)
						require.True(t, sharedfilter.IsPolicyPublished(err))
						require.True(t, m.publicationPending.Load())
					} else {
						require.NoError(t, err)
						require.False(t, m.publicationPending.Load())
					}
					require.True(t, m.initialApplied)
					require.Equal(t, 1, updater.tokens[0].commits)
					if consumed {
						require.Equal(t, 1, owner.drained)
						require.Zero(t, owner.startup)
					} else {
						require.Equal(t, 1, owner.startup)
						require.Zero(t, owner.drained)
					}
					if signed {
						require.Equal(t, 1, boundary.signed)
						require.Zero(t, boundary.initial)
					} else {
						require.Equal(t, 1, boundary.initial)
						require.Zero(t, boundary.signed)
					}
				})
			}
		}
	}
}

type cachedStartupBoundary struct{ initialPublicationBoundary }

func (*cachedStartupBoundary) RequiresInitialPolicyBoundary() bool { return true }

func TestInitializedPolicyBeforeEventConsumerStillUsesStartupSourceBoundary(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "signed"}[signed], func(t *testing.T) {
			owner := &initialPublicationOwner{}
			boundary := &cachedStartupBoundary{}
			var m *Manager
			var next func() error
			if signed {
				f := newCaptureLeaseFixture(t)
				m = f.manager
				m.captureRestarter = owner
				f.install(t, f.sign(t, 1, true))
				snapshot := f.sign(t, 2, true)
				next = func() error {
					if err := m.InitializePolicy(t.Context(), snapshotConnection{snapshot: snapshot}); err != nil {
						return err
					}
					return m.ApplyPendingInitialE()
				}
			} else {
				m = New("edge", owner, noopDisconnectMarker{})
				require.NoError(t, m.SetInitialFilters(nil))
				next = func() error {
					if err := m.SetInitialFilters([]*management.Filter{{Id: "new", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}}); err != nil {
						return err
					}
					return m.ApplyPendingInitialE()
				}
			}
			require.True(t, m.initialApplied)
			owner.startup, owner.drained = 0, 0
			m.SetPolicyChangeCoordinator(boundary)
			require.NoError(t, next())
			require.Equal(t, 1, owner.startup)
			require.Zero(t, owner.drained, "no event analyzer exists to acknowledge a normal drain")
			if signed {
				require.Equal(t, 1, boundary.signed)
			} else {
				require.Equal(t, 1, boundary.initial)
			}
		})
	}
}
