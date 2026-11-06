package mediaadmission

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

func normalizeSelectorPolicy(prefixes []netip.Prefix, capacity int) ([]netip.Prefix, error) {
	if len(prefixes) > capacity {
		return nil, ErrCapacity
	}
	next := make([]netip.Prefix, 0, len(prefixes))
	seen := make(map[netip.Prefix]bool, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().Zone() != "" {
			return nil, errors.New("invalid independent admission prefix")
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, errors.New("mapped IPv4 prefix exceeds address family")
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if !seen[prefix] {
			next = append(next, prefix)
			seen[prefix] = true
		}
	}
	return next, nil
}

// PreparedSelectorPolicy owns a detached, bounded all-domain selector proposal.
// Commit is single-use. A failed publication restores the previous desired sets
// and attempts backend reconciliation; returned errors include any unsuccessful
// restoration. Callers must keep capture fenced on such an error. Successful
// commitment is never undone by Close. Endpoint/call state is not replaced.
type PreparedSelectorPolicy struct {
	mu         sync.Mutex
	controller *Controller
	ctx        context.Context
	prefixes   []netip.Prefix
	noFilters  bool
	baseline   uint64
	closed     bool
	consumed   bool
}

// PrepareSelectorPolicy validates without changing desired sets, status,
// backend maps, timers or owner state. No controller lock is retained while a
// producer drains. A competing selector mutation makes the candidate stale;
// independent endpoint changes and periodic reconciliation do not.
func (c *Controller) PrepareSelectorPolicy(ctx context.Context, prefixes []netip.Prefix, noFilters bool) (*PreparedSelectorPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	var next []netip.Prefix
	var err error
	if c.config.Enabled {
		next, err = normalizeSelectorPolicy(prefixes, c.config.EndpointCapacity)
		if err != nil {
			return nil, err
		}
	}
	return &PreparedSelectorPolicy{controller: c, ctx: ctx, prefixes: next, noFilters: noFilters, baseline: c.selectorVersion}, nil
}

func (p *PreparedSelectorPolicy) Commit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.consumed {
		return errors.New("prepared admission policy has already been consumed")
	}
	p.consumed = true
	if err := p.ctx.Err(); err != nil {
		return err
	}
	c := p.controller
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.publishStatusLocked()
	if c.closed {
		return ErrClosed
	}
	if c.selectorVersion != p.baseline {
		return errors.New("prepared admission policy baseline changed")
	}
	if !c.config.Enabled {
		return nil
	}
	type previousPolicy struct {
		domain    DomainID
		prefixes  []netip.Prefix
		noFilters bool
		rejected  bool
	}
	previous := make([]previousPolicy, 0, len(c.scopes))
	for _, domain := range c.config.Domains() {
		s, err := c.scope(domain)
		if err != nil {
			return err
		}
		previous = append(previous, previousPolicy{domain, append([]netip.Prefix(nil), s.selectors...), s.noFilters, s.selectorsRejected})
	}
	for _, old := range previous {
		if err := c.replaceSelectorsLocked(p.ctx, old.domain, p.prefixes, p.noFilters); err != nil {
			errs := []error{fmt.Errorf("commit admission selector policy: %w", err)}
			for _, restore := range previous {
				if restoreErr := c.replaceSelectorsLocked(p.ctx, restore.domain, restore.prefixes, restore.noFilters); restoreErr != nil {
					errs = append(errs, fmt.Errorf("restore admission selectors: %w", restoreErr))
				}
				if restore.rejected {
					s := c.scopes[restore.domain]
					s.selectorsRejected = true
					errs = append(errs, c.fail(s, errors.New("previous admission selector policy remains rejected")))
				}
			}
			return errors.Join(errs...)
		}
	}
	return nil
}

func (p *PreparedSelectorPolicy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.prefixes = nil
	return nil
}
