package payloadbudget

import "github.com/endorses/lippycat/internal/pkg/packetview"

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
func (p *Pool) TryAcquirePacketAndMetadata(original *packetview.OriginalRecord, analysis, extra []byte, bytes uint64) (*Lease, *MetadataCredit, error) {
	if p == nil {
		return nil, nil, nil
	}
	arrays, count := payloadArrays(original, analysis, extra, nil)
	raw, err := UnionBytes(arrays[:count]...)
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
	groups, needed, err := p.planArrays(arrays, count)
	if err != nil {
		return nil, nil, err
	}
	available := p.limit - p.used
	if needed > available || bytes > available-needed {
		return nil, nil, ErrFull
	}
	p.used += needed + bytes
	p.metadataBytes += bytes
	lease := p.commitGroups(groups)
	if bytes == 0 {
		return lease, nil, nil
	}
	return lease, &MetadataCredit{pool: p, remaining: bytes}, nil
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
	arrays, count := payloadArrays(nil, nil, nil, payload)
	groups, needed, err := p.planArrays(arrays, count)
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
