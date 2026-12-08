package smsflow

import (
	"fmt"
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sms"
)

// SetSIPRetention binds the producer's existing SIP allowances before use. The
// controller owns its claims, never the producer's admission lifecycle.
func (c *Controller) SetSIPRetention(owner *sipretention.Owner) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retention == owner {
		return nil
	}
	if c.used || c.retention != nil {
		return fmt.Errorf("SMS controller retention must be bound before use")
	}
	base, err := owner.TryReserve(0, uint64(unsafe.Sizeof(Controller{})))
	if err != nil {
		return err
	}
	if err := c.assembler.SetSIPRetention(owner); err != nil {
		base.Release()
		return err
	}
	c.baseRetention = base
	c.retention = owner
	if owner != nil {
		c.transactions = nil
		c.references = nil
		c.controls = nil
		c.controlLeases = nil
	}
	return nil
}

func (c *Controller) claim(payload, metadata uint64) *sipretention.Lease {
	if c.retentionErr != nil {
		return nil
	}
	l, err := c.retention.TryReserve(payload, metadata)
	if err != nil {
		c.retentionErr = err
		c.stats.ResourceLimited++
	}
	return l
}

func addCost(total *uint64, n uint64) bool {
	if n > math.MaxUint64-*total {
		return false
	}
	*total += n
	return true
}
func mulCost(n, count uint64) (uint64, bool) {
	if count != 0 && n > math.MaxUint64/count {
		return 0, false
	}
	return n * count, true
}

func resultStrings(r pipeline.SIPResult) [17]string {
	return [17]string{r.CallID, r.Method, r.CSeqMethod, r.ViaBranch, r.ViaTopBranch, r.From, r.To, r.FromUser, r.ToUser, r.FromURI, r.ToURI, r.FromTag, r.ToTag, r.PAssertedIdentity, r.ContentType, r.SourceIP, r.DestinationIP}
}
func messageCost(m *sms.Message) (p, b uint64) {
	if m == nil {
		return
	}
	p = uint64(len(m.Text)) + uint64(len(m.Header)) + uint64(len(m.Assembly.Text))
	b = uint64(len(m.Assembly.Received)) + uint64(len(m.Assembly.Missing)) + uint64(unsafe.Sizeof(*m)) + uint64(len(m.From)) + uint64(len(m.To)) + uint64(len(m.Status)) + uint64(len(m.Encoding)) + uint64(len(m.Direction)) + uint64(len(m.Assembly.ID)) + uint64(len(m.Assembly.Status))
	if m.Concat != nil {
		b += uint64(unsafe.Sizeof(*m.Concat))
	}
	return
}
func ownedResultCost(r pipeline.SIPResult) (p, b uint64, err error) {
	p = uint64(len(r.Body)) + uint64(len(r.SDP))
	b = uint64(unsafe.Sizeof(queuedEntry{}))
	for _, s := range resultStrings(r) {
		if !addCost(&b, uint64(len(s))) {
			return 0, 0, sipretention.ErrTooLarge
		}
	}
	// Two logical map-table generations, with eight-word slots and spare slots.
	slots, ok := mulCost(uint64(len(r.Headers))+8, 2*8*uint64(unsafe.Sizeof(uintptr(0))))
	if !ok || !addCost(&b, slots) {
		return 0, 0, sipretention.ErrTooLarge
	}
	for k, v := range r.Headers {
		if !addCost(&b, uint64(len(k))) || !addCost(&b, uint64(len(v))) {
			return 0, 0, sipretention.ErrTooLarge
		}
	}
	for _, v := range r.MatchedFilterIDs {
		if !addCost(&b, uint64(unsafe.Sizeof(v))) || !addCost(&b, uint64(len(v))) {
			return 0, 0, sipretention.ErrTooLarge
		}
	}
	for _, v := range r.Lifecycle {
		if !addCost(&b, uint64(unsafe.Sizeof(v))) || !addCost(&b, uint64(len(v.Reason))) {
			return 0, 0, sipretention.ErrTooLarge
		}
	}
	mp, mb := messageCost(r.SMS)
	if !addCost(&p, mp) || !addCost(&b, mb) {
		return 0, 0, sipretention.ErrTooLarge
	}
	return
}
func cloneMessage(m *sms.Message) *sms.Message {
	if m == nil {
		return nil
	}
	v := *m
	v.Text = strings.Clone(m.Text)
	v.From = strings.Clone(m.From)
	v.To = strings.Clone(m.To)
	v.Status = sms.DecodeStatus(strings.Clone(string(m.Status)))
	v.Encoding = sms.Encoding(strings.Clone(string(m.Encoding)))
	v.Direction = sms.Direction(strings.Clone(string(m.Direction)))
	v.Assembly.ID = strings.Clone(m.Assembly.ID)
	v.Assembly.Status = sms.AssemblyStatus(strings.Clone(string(m.Assembly.Status)))
	v.Assembly.Text = strings.Clone(m.Assembly.Text)
	v.Header = make([]byte, len(m.Header))
	copy(v.Header, m.Header)
	v.Assembly.Received = make([]uint8, len(m.Assembly.Received))
	copy(v.Assembly.Received, m.Assembly.Received)
	v.Assembly.Missing = make([]uint8, len(m.Assembly.Missing))
	copy(v.Assembly.Missing, m.Assembly.Missing)
	if m.Concat != nil {
		x := *m.Concat
		v.Concat = &x
	}
	return &v
}
func cloneResult(r pipeline.SIPResult) pipeline.SIPResult {
	r.CallID = strings.Clone(r.CallID)
	r.Method = strings.Clone(r.Method)
	r.CSeqMethod = strings.Clone(r.CSeqMethod)
	r.ViaBranch = strings.Clone(r.ViaBranch)
	r.ViaTopBranch = strings.Clone(r.ViaTopBranch)
	r.From = strings.Clone(r.From)
	r.To = strings.Clone(r.To)
	r.FromUser = strings.Clone(r.FromUser)
	r.ToUser = strings.Clone(r.ToUser)
	r.FromURI = strings.Clone(r.FromURI)
	r.ToURI = strings.Clone(r.ToURI)
	r.FromTag = strings.Clone(r.FromTag)
	r.ToTag = strings.Clone(r.ToTag)
	r.PAssertedIdentity = strings.Clone(r.PAssertedIdentity)
	r.ContentType = strings.Clone(r.ContentType)
	r.SourceIP = strings.Clone(r.SourceIP)
	r.DestinationIP = strings.Clone(r.DestinationIP)
	body := make([]byte, len(r.Body))
	copy(body, r.Body)
	r.Body = body
	sdp := make([]byte, len(r.SDP))
	copy(sdp, r.SDP)
	r.SDP = sdp
	r.SMS = cloneMessage(r.SMS)
	if r.Headers != nil {
		h := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			h[strings.Clone(k)] = strings.Clone(v)
		}
		r.Headers = h
	}
	ids := make([]string, len(r.MatchedFilterIDs))
	for i, v := range r.MatchedFilterIDs {
		ids[i] = strings.Clone(v)
	}
	r.MatchedFilterIDs = ids
	life := make([]pipeline.CallLifecycleObservation, len(r.Lifecycle))
	copy(life, r.Lifecycle)
	for i := range life {
		life[i].Reason = strings.Clone(life[i].Reason)
	}
	r.Lifecycle = life
	return r
}

// processWorkspace accounts the synchronous encodings before any key or decoder
// allocation. A quoted byte occupies at most six output bytes. Geometric append
// backing (up to twice the encoded extent), its replacement predecessor and the
// final immutable conversion coexist: 4*6 bytes per supplied byte suffice.
// Body/SMS content remains on the payload axis; identities and status text are
// metadata. Numeric key fields and the bounded fingerprint field vector use a
// separate fixed 512-byte source envelope before the same expansion.
func (c *Controller) processWorkspace(r pipeline.SIPResult, path observationscope.Scope) (*sipretention.Lease, error) {
	if c.retention == nil {
		return nil, nil
	}
	p := uint64(len(r.Body))
	b := uint64(512)
	if path.Available() && !addCost(&b, uint64(path.RetainedTextBytes())+64) {
		return nil, sipretention.ErrTooLarge
	}
	for _, v := range resultStrings(r) {
		if !addCost(&b, uint64(len(v))) {
			return nil, sipretention.ErrTooLarge
		}
	}
	if r.SMS != nil {
		m := r.SMS
		if !addCost(&p, uint64(len(m.Text))) || !addCost(&p, uint64(len(m.Header))) {
			return nil, sipretention.ErrTooLarge
		}
		for _, v := range []string{m.From, m.To, string(m.Status), string(m.Encoding), string(m.Direction)} {
			if !addCost(&b, uint64(len(v))) {
				return nil, sipretention.ErrTooLarge
			}
		}
	}
	if r.Packet != nil {
		s := r.Packet.Source
		for _, v := range []string{s.NodeID, s.ProducerSessionID, s.CaptureEpoch, s.InterfaceName, s.InputFile} {
			if !addCost(&b, uint64(len(v))) {
				return nil, sipretention.ErrTooLarge
			}
		}
	}
	var ok bool
	p, ok = mulCost(p, 24)
	if !ok {
		return nil, sipretention.ErrTooLarge
	}
	b, ok = mulCost(b, 24)
	if !ok {
		return nil, sipretention.ErrTooLarge
	}
	// Decode owns at most 160 UTF-8 septets, a 140-octet header, and a
	// 20-digit address; double backing plus normalized result fits 4096 bytes.
	if !addCost(&p, 4096) || !addCost(&b, uint64(unsafe.Sizeof(sms.Message{}))+uint64(unsafe.Sizeof(sms.Concatenation{}))) {
		return nil, sipretention.ErrTooLarge
	}
	// mime.ParseMediaType parameter keys/values and both map generations: each
	// parameter needs at least two source bytes, with two eight-word map slots,
	// two string descriptors and cloned text per source extent.
	mime, ok := mulCost(uint64(len(r.ContentType)), 160)
	if !ok || !addCost(&b, mime) {
		return nil, sipretention.ErrTooLarge
	}
	n := uint64(len(c.transactions)) + 1
	v, ok := mulCost(n, 16*uint64(unsafe.Sizeof((*decision)(nil))))
	if !ok || !addCost(&b, v) {
		return nil, sipretention.ErrTooLarge
	}
	v, ok = mulCost(uint64(c.stats.PendingMessages)+1, 4*uint64(unsafe.Sizeof(queuedEntry{})))
	if !ok || !addCost(&b, v) {
		return nil, sipretention.ErrTooLarge
	}
	return c.retention.TryReserve(p, b)
}

// Match collects every matching pattern. Its lowercased UTF-8 input can grow
// to three bytes per original byte; string and byte backing coexist. At most
// one result per input position and configured pattern is returned, with twice
// that extent for append capacity plus its predecessor during growth.
func (c *Controller) matchWorkspace(m *sms.Message) (*sipretention.Lease, error) {
	if c.retention == nil {
		return nil, nil
	}
	text := m.Text
	if m.Concat != nil {
		text = m.Assembly.Text
	}
	n, ok := mulCost(uint64(len(text)), 3)
	if !ok {
		return nil, sipretention.ErrTooLarge
	}
	p, ok := mulCost(n, 2)
	if !ok {
		return nil, sipretention.ErrTooLarge
	}
	count, ok := mulCost(n, uint64(len(c.config.Keywords)))
	if !ok {
		return nil, sipretention.ErrTooLarge
	}
	b, ok := mulCost(count, 4*uint64(unsafe.Sizeof(ahocorasick.MatchResult{})))
	if !ok {
		return nil, sipretention.ErrTooLarge
	}
	return c.retention.TryReserve(p, b)
}

// Map backing remains charged independently of live entries. Deletion does not
// release capacity. Replacements are precharged in full while the old table is
// reachable; eight-word slots cover key/value storage and overflow bookkeeping,
// with two table generations and eight spare slots per logical capacity.
func (c *Controller) ensureIndex(index, needed int) bool {
	if c.retention == nil {
		return true
	}
	if needed <= c.indexCapacity[index] {
		return true
	}
	capacity := max(needed, 8)
	if old := c.indexCapacity[index]; old > 0 {
		if old > math.MaxInt/2 {
			c.retentionErr = sipretention.ErrTooLarge
			return false
		}
		capacity = max(capacity, old*2)
	}
	bytes, ok := mulCost(uint64(capacity)+8, 2*8*uint64(unsafe.Sizeof(uintptr(0))))
	if !ok {
		c.retentionErr = sipretention.ErrTooLarge
		return false
	}
	lease := c.claim(0, bytes)
	if c.retentionErr != nil {
		return false
	}
	switch index {
	case 0:
		m := make(map[string]*decision, capacity)
		for k, v := range c.transactions {
			m[k] = v
		}
		c.transactions = m
	case 1:
		m := make(map[string]referenceDecision, capacity)
		for k, v := range c.references {
			m[k] = v
		}
		c.references = m
	case 2:
		m := make(map[string][]string, capacity)
		for k, v := range c.controls {
			m[k] = v
		}
		c.controls = m
	case 3:
		m := make(map[string]*sipretention.Lease, capacity)
		for k, v := range c.controlLeases {
			m[k] = v
		}
		c.controlLeases = m
	}
	old := c.indexRetention[index]
	c.indexRetention[index] = lease
	c.indexCapacity[index] = capacity
	old.Release()
	return true
}
func (c *Controller) clearIndexes() {
	if c.retention != nil {
		c.transactions = nil
		c.references = nil
		c.controls = nil
		c.controlLeases = nil
	} else if c.matcher.Enabled() {
		c.transactions = make(map[string]*decision)
		c.references = make(map[string]referenceDecision)
		c.controls = make(map[string][]string)
		c.controlLeases = make(map[string]*sipretention.Lease)
	}
	for i, l := range c.indexRetention {
		l.Release()
		c.indexRetention[i] = nil
		c.indexCapacity[i] = 0
	}
}
