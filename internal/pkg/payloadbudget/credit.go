package payloadbudget

// Credit reserves a conservative disk replay upper bound before allocating its
// bounded decode scratch. Conversion transfers that charge to exact array refs.
// It is single-owner; its methods serialize through the owning pool.
type Credit struct {
	pool      *Pool
	admitted  uint64
	remaining uint64
	closed    bool
}

func (p *Pool) TryCredit(bytes uint64) (*Credit, error) {
	return p.TryCreditWithPinned(bytes, 0)
}

// TryCreditWithPinned accounts for the caller's existing reservations that
// cannot be released before this replay settles. They are already charged to
// the pool and only affect whether retrying can ever satisfy this admission.
func (p *Pool) TryCreditWithPinned(bytes, pinned uint64) (*Credit, error) {
	if p == nil {
		return nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrClosed
	}
	if pinned > p.limit || bytes > p.limit-pinned {
		return nil, ErrTooLarge
	}
	if bytes > p.limit-p.used {
		return nil, ErrFull
	}
	p.used += bytes
	p.diskCredit += bytes
	return &Credit{pool: p, admitted: pinned + bytes, remaining: bytes}, nil
}
func (c *Credit) Acquire(original PhysicalBacking, analysis []byte) (*Lease, error) {
	return c.AcquireWithExtra(original, analysis, nil)
}
func (c *Credit) AcquireWithExtra(original PhysicalBacking, analysis, extra []byte) (*Lease, error) {
	return c.AcquireWithMetadata(original, analysis, extra, nil)
}

// AcquireWithMetadata transfers credit to all retained packet and encoded metadata spans.
func (c *Credit) AcquireWithMetadata(original PhysicalBacking, analysis, extra, metadata []byte) (*Lease, error) {
	if c == nil {
		return nil, nil
	}
	arrays, count := payloadArrays(original, analysis, extra, metadata)
	return c.AcquireSpans(arrays[:count])
}

// AcquireSpans transfers prepaid disk bytes to the complete backing union.
func (c *Credit) AcquireSpans(arrays [][]byte) (*Lease, error) {
	if c == nil {
		return nil, nil
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed || p.closed {
		return nil, ErrClosed
	}
	groups, needed, err := p.planArrays(arrays)
	if err != nil {
		return nil, err
	}
	if needed > c.remaining {
		return nil, ErrTooLarge
	}
	c.remaining -= needed
	p.diskCredit -= needed
	return p.commitGroups(groups), nil
}

// TransferMetadata gives a decoded artifact part of the existing replay allowance.
func (c *Credit) TransferMetadata(bytes uint64) (*MetadataCredit, error) {
	if c == nil || bytes == 0 {
		return nil, nil
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed || p.closed {
		return nil, ErrClosed
	}
	if bytes > c.remaining {
		return nil, ErrTooLarge
	}
	c.remaining -= bytes
	p.diskCredit -= bytes
	p.metadataBytes += bytes
	return &MetadataCredit{pool: p, remaining: bytes}, nil
}

// EnsureRemaining funds the next stage of a single replay record after its
// already-transferred backing and evidence have been measured. Other owners
// may release space; this record's own transfers must fit alongside the rest.
func (c *Credit) EnsureRemaining(bytes uint64) error {
	if c == nil {
		return nil
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed || p.closed {
		return ErrClosed
	}
	if bytes <= c.remaining {
		return nil
	}
	add := bytes - c.remaining
	if add > p.limit-c.admitted {
		return ErrTooLarge
	}
	if add > p.limit-p.used {
		return ErrFull
	}
	c.admitted += add
	c.remaining += add
	p.used += add
	p.diskCredit += add
	return nil
}

func (c *Credit) Close() {
	if c == nil {
		return
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	p.used -= c.remaining
	p.diskCredit -= c.remaining
	c.remaining = 0
	close(p.changed)
	p.changed = make(chan struct{})
}

// OwnedBy compares the immutable reservation owner without consuming credit.
func (c *Credit) OwnedBy(pool *Pool) bool { return c != nil && c.pool == pool }
