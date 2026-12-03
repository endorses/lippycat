package payloadbudget

// MetadataCredit reserves a logical normalization allowance before encoding or
// cloning. Encoded bytes transfer atomically to ordinary array backing; the
// remaining summary/string/descriptor allowance stays distinct until Close.
// This is an explicit retained-data model, not a Go heap or RSS measurement.
type MetadataCredit struct {
	pool      *Pool
	remaining uint64
	closed    bool
}

func (p *Pool) TryMetadataCredit(bytes uint64) (*MetadataCredit, error) {
	if p == nil {
		return nil, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, ErrClosed
	}
	if bytes > p.limit {
		return nil, ErrTooLarge
	}
	if bytes > p.limit-p.used {
		return nil, ErrFull
	}
	p.used += bytes
	p.metadataBytes += bytes
	return &MetadataCredit{pool: p, remaining: bytes}, nil
}

// TryAcquirePacketAndMetadata reserves packet backing and normalization in one
// attempt. A refused attempt leaves both allowances available to other work.
func (p *Pool) TryAcquirePacketAndMetadata(original PhysicalBacking, analysis, extra []byte, bytes uint64) (*Lease, *MetadataCredit, error) {
	return p.TryAcquireWithMetadataCredit(original, analysis, extra, nil, bytes)
}

// TryAcquireWithMetadataCredit admits existing packet and encoded metadata
// arrays together with the allowance for bytes that still need to be copied.
func (p *Pool) TryAcquireWithMetadataCredit(original PhysicalBacking, analysis, extra, encoded []byte, bytes uint64) (*Lease, *MetadataCredit, error) {
	if p == nil {
		return nil, nil, nil
	}
	arrays, count := payloadArrays(original, analysis, extra, encoded)
	return p.TryAcquireSpansWithMetadataCredit(arrays[:count], bytes)
}

// TryAcquireSpansWithMetadataCredit admits the entire backing union and the
// new metadata allowance atomically, including products with many originals.
func (p *Pool) TryAcquireSpansWithMetadataCredit(arrays [][]byte, bytes uint64) (*Lease, *MetadataCredit, error) {
	if bytes == 0 {
		lease, _, err := p.tryAcquireSpans(arrays)
		return lease, nil, err
	}
	if p == nil {
		return nil, nil, nil
	}
	raw, err := UnionBytes(arrays...)
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, nil, ErrClosed
	}
	if raw > p.limit || bytes > p.limit-raw {
		return nil, nil, ErrTooLarge
	}
	groups, needed, err := p.planArrays(arrays)
	if err != nil {
		return nil, nil, err
	}
	available := p.limit - p.used
	if needed > available || bytes > available-needed {
		return nil, nil, ErrFull
	}
	p.used += needed + bytes
	p.metadataBytes += bytes
	return p.commitGroups(groups), &MetadataCredit{pool: p, remaining: bytes}, nil
}

// AcquirePayload transfers only the new retained array union from this credit.
// It never releases the residual allowance or charges the same bytes twice.
func (c *MetadataCredit) AcquirePayload(payload []byte) (*Lease, error) {
	if c == nil {
		return nil, nil
	}
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed || p.closed {
		return nil, ErrClosed
	}
	groups, needed, err := p.planArrays([][]byte{payload})
	if err != nil {
		return nil, err
	}
	encodedBytes := uint64(len(payload))
	if encodedBytes > c.remaining || needed > encodedBytes {
		return nil, ErrTooLarge
	}
	// Consume the entire pre-admitted encoded span. An existing array lease
	// already pays any overlapping bytes, so refund that overlap immediately.
	c.remaining -= encodedBytes
	p.metadataBytes -= encodedBytes
	refund := encodedBytes - needed
	p.used -= refund
	lease := p.commitGroups(groups)
	if refund != 0 {
		close(p.changed)
		p.changed = make(chan struct{})
	}
	return lease, nil
}

// Split gives an independently retained artifact its share of a combined reservation.
func (c *MetadataCredit) Split(bytes uint64) (*MetadataCredit, error) {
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
	return &MetadataCredit{pool: p, remaining: bytes}, nil
}

// OwnedBy reports which pool funded this credit. A nil credit has no owner.
func (c *MetadataCredit) OwnedBy(pool *Pool) bool { return c != nil && c.pool == pool }

func (c *MetadataCredit) Remaining() uint64 {
	if c == nil {
		return 0
	}
	c.pool.mu.Lock()
	defer c.pool.mu.Unlock()
	return c.remaining
}
func (c *MetadataCredit) Close() {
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
	p.metadataBytes -= c.remaining
	c.remaining = 0
	close(p.changed)
	p.changed = make(chan struct{})
}

// Resize adjusts an exclusively owned scalar reservation after revalidation.
// A refused increase leaves the previous reservation intact.
func (c *MetadataCredit) Resize(bytes uint64) error {
	p := c.pool
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.closed || p.closed && bytes > c.remaining {
		return ErrClosed
	}
	if bytes > p.limit {
		return ErrTooLarge
	}
	if bytes > c.remaining {
		add := bytes - c.remaining
		if add > p.limit-p.used {
			return ErrFull
		}
		p.metadataBytes += add
		p.used += add
	} else if bytes < c.remaining {
		refund := c.remaining - bytes
		p.used -= refund
		p.metadataBytes -= refund
		close(p.changed)
		p.changed = make(chan struct{})
	}
	c.remaining = bytes
	return nil
}
