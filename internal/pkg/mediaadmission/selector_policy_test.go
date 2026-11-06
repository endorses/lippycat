package mediaadmission

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPreparedSelectorsHaveNoPublicationEffectsUntilCommit(t *testing.T) {
	c, backend := testController(t, func(config *Config) { config.InterfaceDomains = map[string]DomainID{"other": 7} })
	old := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	for _, domain := range c.config.Domains() {
		require.NoError(t, c.ReplaceSelectors(t.Context(), domain, old, false))
	}
	status, version := c.Status(), c.selectorVersion
	input := []netip.Prefix{netip.MustParsePrefix("198.51.100.99/24")}
	pending, err := c.PrepareSelectorPolicy(t.Context(), input, true)
	require.NoError(t, err)
	input[0] = netip.MustParsePrefix("203.0.113.0/24")
	require.Equal(t, status, c.Status())
	require.Equal(t, version, c.selectorVersion)
	for _, domain := range c.config.Domains() {
		require.Equal(t, old, backend.prefixes[domain])
	}
	require.NoError(t, pending.Commit())
	require.Error(t, pending.Commit(), "a candidate is consumed once")
	require.NoError(t, pending.Close())
	require.NoError(t, pending.Close())
	for _, domain := range c.config.Domains() {
		require.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, backend.prefixes[domain])
		require.True(t, backend.noFilters[domain])
	}

	status, version = c.Status(), c.selectorVersion
	rejected, err := c.PrepareSelectorPolicy(t.Context(), nil, false)
	require.NoError(t, err)
	require.NoError(t, rejected.Close())
	require.Error(t, rejected.Commit())
	require.Equal(t, status, c.Status())
	require.Equal(t, version, c.selectorVersion)
	_, err = c.PrepareSelectorPolicy(t.Context(), []netip.Prefix{{}}, false)
	require.Error(t, err)
	require.Equal(t, status, c.Status(), "invalid preparation cannot degrade the installed policy")
	require.Equal(t, version, c.selectorVersion)
}

var errPreparedSelectorWrite = errors.New("injected selector write failure")

type selectorWriteFailure struct {
	*fakeBackend
	domain    DomainID
	remaining int
}

func (b *selectorWriteFailure) ReplaceSelectors(ctx context.Context, domain DomainID, prefixes []netip.Prefix, noFilters bool) error {
	if err := b.fakeBackend.ReplaceSelectors(ctx, domain, prefixes, noFilters); err != nil {
		return err
	}
	if domain == b.domain && b.remaining > 0 {
		b.remaining--
		return errPreparedSelectorWrite // Mutation may already have happened.
	}
	return nil
}

func TestPreparedSelectorsRestoreEveryDomainAfterPartialBackendFailure(t *testing.T) {
	for _, failures := range []int{1, 2} {
		t.Run(map[int]string{1: "restored", 2: "restoration_needs_reconciliation"}[failures], func(t *testing.T) {
			config := DefaultConfig()
			config.Enabled = true
			config.InterfaceDomains = map[string]DomainID{"other": 7}
			backend := &selectorWriteFailure{fakeBackend: newFake(), domain: 7}
			c, err := NewController(t.Context(), config, backend)
			require.NoError(t, err)
			old := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			for _, domain := range config.Domains() {
				require.NoError(t, c.ReplaceSelectors(t.Context(), domain, old, false))
			}
			owner := begin(t, c, 0, "uninterrupted-call")
			require.NoError(t, c.UpdateOwner(t.Context(), 0, owner, []EndpointKey{ep(0, 10000)}))
			pending, err := c.PrepareSelectorPolicy(t.Context(), []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, true)
			require.NoError(t, err)
			backend.remaining = failures
			err = pending.Commit()
			require.ErrorIs(t, err, errPreparedSelectorWrite)
			if failures > 1 {
				require.ErrorContains(t, err, "restore admission selectors")
			}
			require.NoError(t, pending.Close())
			for _, domain := range config.Domains() {
				require.Equal(t, old, c.scopes[domain].selectors, "reconciliation must never retry the rejected candidate")
				require.False(t, c.scopes[domain].noFilters)
				require.NoError(t, c.Reconcile(t.Context(), domain))
				require.Equal(t, old, backend.prefixes[domain])
				require.False(t, backend.noFilters[domain])
			}
			require.NoError(t, c.UpdateOwner(t.Context(), 0, owner, []EndpointKey{ep(0, 10000)}), "selector rejection cannot retire endpoint owners")
		})
	}
}

func TestPreparedSelectorBaselineTracksSelectorsAndClosureNotCalls(t *testing.T) {
	c, _ := testController(t, nil)
	pending, err := c.PrepareSelectorPolicy(t.Context(), nil, false)
	require.NoError(t, err)
	owner := begin(t, c, 0, "new-call")
	require.NoError(t, c.UpdateOwner(t.Context(), 0, owner, []EndpointKey{ep(0, 10000)}))
	require.NoError(t, pending.Commit(), "ordinary call progress cannot stale a selector candidate")
	require.NoError(t, pending.Close())

	pending, err = c.PrepareSelectorPolicy(t.Context(), nil, false)
	require.NoError(t, err)
	require.NoError(t, c.ReplaceSelectors(t.Context(), 0, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, false))
	require.ErrorContains(t, pending.Commit(), "baseline changed")
	require.NoError(t, pending.Close())
	pending, err = c.PrepareSelectorPolicy(t.Context(), nil, false)
	require.NoError(t, err)
	require.NoError(t, c.Close(t.Context()))
	require.ErrorIs(t, pending.Commit(), ErrClosed)
	require.NoError(t, pending.Close())
}

func TestPreparedSelectorCancellationDoesNotPublish(t *testing.T) {
	c, backend := testController(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	pending, err := c.PrepareSelectorPolicy(ctx, nil, true)
	require.NoError(t, err)
	cancel()
	require.ErrorIs(t, pending.Commit(), context.Canceled)
	require.Empty(t, backend.prefixes)
	require.NoError(t, pending.Close())
	_, err = c.PrepareSelectorPolicy(ctx, nil, true)
	require.ErrorIs(t, err, context.Canceled)
}
