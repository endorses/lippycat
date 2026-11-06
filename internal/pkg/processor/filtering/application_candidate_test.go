package filtering

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

var errLocalPrepare = errors.New("local matcher construction refused")
var errLocalClose = errors.New("local candidate cleanup failed")

type localPreparedTestApp struct {
	tokens                            []*localPreparedTestToken
	prepareErr, baselineErr, closeErr error
	legacy                            int
	installed                         []*management.Filter
}

func (a *localPreparedTestApp) UpdateFiltersChecked([]*management.Filter) error {
	a.legacy++
	return errors.New("prepared app cannot use legacy rebuilding")
}
func (a *localPreparedTestApp) PrepareFiltersStateChecked(filters []*management.Filter, _ bool) (sharedfilter.PreparedApplicationPolicy, error) {
	if a.prepareErr != nil {
		return nil, a.prepareErr
	}
	token := &localPreparedTestToken{app: a, filters: cloneFilterSlice(filters), closeErr: a.closeErr}
	a.tokens = append(a.tokens, token)
	return token, nil
}

type localPreparedTestToken struct {
	app             *localPreparedTestApp
	filters         []*management.Filter
	commits, closes int
	closed          bool
	closeErr        error
}

func (p *localPreparedTestToken) ValidateBaseline() error { return p.app.baselineErr }
func (p *localPreparedTestToken) Commit() error {
	if p.closed || p.commits > 0 {
		return errors.New("candidate reused")
	}
	p.commits++
	p.app.installed = cloneFilterSlice(p.filters)
	return nil
}
func (p *localPreparedTestToken) Close() error {
	if !p.closed {
		p.closed = true
		p.closes++
	}
	return p.closeErr
}

type localPreparedTestCoordinator struct {
	target                  *LocalTarget
	calls, metadata, legacy int
	before                  func()
	reject                  error
	skip                    bool
	after                   error
}

func (c *localPreparedTestCoordinator) ReconcileLocalFilterChange(LocalFilterChange) error {
	c.legacy++
	return errors.New("unexpected legacy boundary")
}
func (c *localPreparedTestCoordinator) ReconcilePreparedLocalFilterChange(change LocalFilterChange, token sharedfilter.PreparedApplicationPolicy) error {
	c.calls++
	if c.before != nil {
		c.before()
	}
	if c.reject != nil {
		return c.reject
	}
	if c.skip {
		return nil
	}
	if err := c.target.ApplyPreparedApplicationPolicy(change.Next, token); err != nil {
		return err
	}
	return c.after
}
func (c *localPreparedTestCoordinator) PublishPreparedLocalFilterMetadata(policy LocalFilterPolicy, token sharedfilter.PreparedApplicationPolicy) error {
	c.metadata++
	if c.before != nil {
		c.before()
	}
	if c.reject != nil {
		return c.reject
	}
	return c.target.ApplyPreparedEquivalentApplicationPolicy(policy, token)
}
func localPreparedTestFilter() *management.Filter {
	return &management.Filter{Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true, Revision: 1}
}

func TestLocalMatcherPreparationPrecedesSourceAndCoordinator(t *testing.T) {
	for _, operation := range []string{"single", "batch", "shared", "base"} {
		t.Run(operation, func(t *testing.T) {
			app := &localPreparedTestApp{prepareErr: errLocalPrepare}
			bpf := &mockBPFUpdater{}
			target := NewLocalTarget(LocalTargetConfig{})
			target.SetApplicationFilter(app)
			target.SetBPFUpdater(bpf)
			coordinator := &localPreparedTestCoordinator{target: target}
			target.SetCoordinator(coordinator)
			var err error
			switch operation {
			case "single":
				_, err = target.ApplyFilter(localPreparedTestFilter())
			case "batch":
				_, err = target.ApplyFilterBatch([]*management.Filter{localPreparedTestFilter()})
			case "shared":
				f := localPreparedTestFilter()
				f.Id = "shared/capture/sip"
				err = target.ReplaceSharedSnapshot("shared/capture/", []*management.Filter{f})
			case "base":
				err = target.SetBaseBPF("udp")
			}
			require.ErrorIs(t, err, errLocalPrepare)
			require.False(t, target.IsPolicyInitialized())
			require.Empty(t, target.GetActiveFilters())
			require.Empty(t, target.GetBaseBPF())
			require.Zero(t, bpf.FilterCount())
			require.Zero(t, coordinator.calls)
			require.Zero(t, app.legacy)
		})
	}
}

func TestLocalPreparedApplicationUsesOneCandidateAndMetadataReceiverOwnership(t *testing.T) {
	app := &localPreparedTestApp{}
	target := NewLocalTarget(LocalTargetConfig{})
	target.SetApplicationFilter(app)
	coordinator := &localPreparedTestCoordinator{target: target}
	target.SetCoordinator(coordinator)
	coordinator.before = func() { require.Len(t, app.tokens, 1); require.Zero(t, app.tokens[0].commits) }
	filter := localPreparedTestFilter()
	_, err := target.ApplyFilter(filter)
	require.NoError(t, err)
	require.Len(t, app.tokens, 1)
	require.Equal(t, 1, app.tokens[0].commits)
	require.Equal(t, 1, app.tokens[0].closes)
	require.Equal(t, 1, coordinator.calls)
	coordinator.before = nil
	_, err = target.ApplyFilter(filter)
	require.NoError(t, err)
	require.Len(t, app.tokens, 1, "identical policy needs no matcher candidate")
	renewal := proto.Clone(filter).(*management.Filter)
	renewal.Revision = 2
	renewal.Description = "current metadata"
	_, err = target.ApplyFilter(renewal)
	require.NoError(t, err)
	require.Len(t, app.tokens, 2)
	require.Equal(t, 1, coordinator.calls)
	require.Equal(t, 1, coordinator.metadata)
	require.Equal(t, 1, app.tokens[1].commits)
	require.Equal(t, 1, app.tokens[1].closes)
	require.Equal(t, uint64(2), app.installed[0].Revision)
	require.Zero(t, app.legacy)
	require.Error(t, target.ApplyPreparedEquivalentApplicationPolicy(clonePolicy(target.effectivePolicy), app.tokens[1]), "closed or unrelated token cannot be published outside owned mutation")
}

func TestLocalPreparedCandidateAbortsBeforePublication(t *testing.T) {
	for _, mode := range []string{"baseline", "boundary", "missing_commit", "legacy_coordinator"} {
		t.Run(mode, func(t *testing.T) {
			app := &localPreparedTestApp{}
			target := NewLocalTarget(LocalTargetConfig{})
			target.SetApplicationFilter(app)
			coordinator := &localPreparedTestCoordinator{target: target}
			target.SetCoordinator(coordinator)
			switch mode {
			case "baseline":
				app.baselineErr = errLocalPrepare
			case "boundary":
				coordinator.reject = errLocalPrepare
			case "missing_commit":
				coordinator.skip = true
			case "legacy_coordinator":
				target.SetCoordinator(&recordingLocalFilterCoordinator{})
			}
			_, err := target.ApplyFilter(localPreparedTestFilter())
			require.Error(t, err)
			require.False(t, sharedfilter.IsPolicyPublished(err))
			require.False(t, target.IsPolicyInitialized())
			require.Empty(t, target.GetActiveFilters())
			require.Len(t, app.tokens, 1)
			require.Zero(t, app.tokens[0].commits)
			require.Equal(t, 1, app.tokens[0].closes)
			require.Zero(t, app.legacy)
		})
	}
}

func TestLocalPublishedCleanupOrContinuationPreservesTargetState(t *testing.T) {
	for _, mode := range []string{"cleanup", "continuation"} {
		t.Run(mode, func(t *testing.T) {
			app := &localPreparedTestApp{}
			target := NewLocalTarget(LocalTargetConfig{})
			target.SetApplicationFilter(app)
			coordinator := &localPreparedTestCoordinator{target: target}
			target.SetCoordinator(coordinator)
			if mode == "cleanup" {
				app.closeErr = errLocalClose
			} else {
				coordinator.after = errLocalClose
			}
			filter := localPreparedTestFilter()
			_, err := target.ApplyFilter(filter)
			require.ErrorIs(t, err, errLocalClose)
			require.True(t, sharedfilter.IsPolicyPublished(err))
			require.True(t, target.IsPolicyInitialized())
			require.True(t, proto.Equal(filter, target.GetActiveFilters()[0]))
			require.True(t, proto.Equal(filter, app.installed[0]))
			require.Equal(t, 1, app.tokens[0].commits)
			require.Equal(t, 1, app.tokens[0].closes)
		})
	}
}

func TestLocalPreparedDirectPublicationAndRemove(t *testing.T) {
	app := &localPreparedTestApp{}
	target := NewLocalTarget(LocalTargetConfig{})
	target.SetApplicationFilter(app)
	bpf := &mockBPFUpdater{}
	target.SetBPFUpdater(bpf)
	_, err := target.ApplyFilter(localPreparedTestFilter())
	require.NoError(t, err)
	require.Len(t, app.tokens, 1)
	require.Equal(t, 1, app.tokens[0].commits)
	app.prepareErr = errLocalPrepare
	before := bpf.FilterCount()
	_, err = target.RemoveFilter("sip")
	require.ErrorIs(t, err, errLocalPrepare)
	require.Equal(t, before, bpf.FilterCount())
	require.Len(t, target.GetActiveFilters(), 1)
	app.prepareErr = nil
	_, err = target.RemoveFilter("sip")
	require.NoError(t, err)
	require.Empty(t, target.GetActiveFilters())
	require.Len(t, app.tokens, 2)
	require.Equal(t, 1, app.tokens[1].commits)
	require.Zero(t, app.legacy)
}

func TestLocalPublishedPendingRetriesCaptureAndKeepsConfirmedBPF(t *testing.T) {
	app := &localPreparedTestApp{}
	target := NewLocalTarget(LocalTargetConfig{})
	target.SetApplicationFilter(app)
	coordinator := &localPreparedTestCoordinator{target: target}
	target.SetCoordinator(coordinator)
	first := &management.Filter{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true, Revision: 1}
	_, err := target.ApplyFilter(first)
	require.NoError(t, err)
	confirmed := target.lastAppliedBPF
	changed := proto.Clone(first).(*management.Filter)
	changed.Pattern = "tcp"
	changed.Revision = 2
	coordinator.after = errLocalClose
	_, err = target.ApplyFilter(changed)
	require.True(t, sharedfilter.IsPolicyPublished(err))
	require.True(t, target.PolicyPublicationPending())
	require.Equal(t, confirmed, target.lastAppliedBPF)
	before := coordinator.calls
	coordinator.after = nil
	_, err = target.ApplyFilter(changed)
	require.NoError(t, err)
	require.Equal(t, before+1, coordinator.calls, "identical retry must repair the unfinished boundary")
	require.False(t, target.PolicyPublicationPending())
	require.Zero(t, coordinator.metadata, "pending publication cannot take metadata-only fast path")
}
