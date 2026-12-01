package sms

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

// SetSIPRetention binds one capture's shared allowance before observations.
// Repeating the same binding is harmless; binding after use cannot adopt state
// that was already allocated outside that allowance.
func (a *Assembler) SetSIPRetention(owner *sipretention.Owner) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.owner == owner {
		return nil
	}
	if a.started || a.closed {
		return errors.New("SMS assembler retention must be configured before use")
	}
	a.owner = owner
	if owner != nil {
		a.groups = nil
	}
	return nil
}

type retentionCost struct{ payload, metadata uint64 }

func (c *retentionCost) add(payload, metadata uint64) error {
	if payload > math.MaxUint64-c.payload || metadata > math.MaxUint64-c.metadata {
		return sipretention.ErrTooLarge
	}
	c.payload += payload
	c.metadata += metadata
	return nil
}

func messageCost(m *Message, includeAssembly bool) retentionCost {
	if m == nil {
		return retentionCost{}
	}
	c := retentionCost{payload: uint64(len(m.Text)) + uint64(len(m.Header)), metadata: uint64(unsafe.Sizeof(Message{}))}
	for _, text := range []string{string(m.Status), string(m.Encoding), string(m.Direction), m.From, m.To} {
		c.metadata += uint64(len(text))
	}
	if m.Concat != nil {
		c.metadata += uint64(unsafe.Sizeof(Concatenation{}))
	}
	if includeAssembly {
		c.payload += uint64(len(m.Assembly.Text))
		c.metadata += uint64(len(m.Assembly.ID)) + uint64(len(m.Assembly.Status)) + uint64(len(m.Assembly.Received)) + uint64(len(m.Assembly.Missing))
	}
	return c
}

func cloneMessageOwned(m *Message, includeAssembly bool) *Message {
	if m == nil {
		return nil
	}
	out := *m
	out.Text, out.From, out.To = strings.Clone(m.Text), strings.Clone(m.From), strings.Clone(m.To)
	out.Status, out.Encoding, out.Direction = DecodeStatus(strings.Clone(string(m.Status))), Encoding(strings.Clone(string(m.Encoding))), Direction(strings.Clone(string(m.Direction)))
	if m.Concat != nil {
		value := *m.Concat
		out.Concat = &value
	}
	out.Header = make([]byte, len(m.Header))
	copy(out.Header, m.Header)
	out.Assembly = AssemblyInfo{}
	if includeAssembly {
		out.Assembly = m.Assembly
		out.Assembly.ID, out.Assembly.Text, out.Assembly.Status = strings.Clone(m.Assembly.ID), strings.Clone(m.Assembly.Text), AssemblyStatus(strings.Clone(string(m.Assembly.Status)))
		out.Assembly.Received = make([]uint8, len(m.Assembly.Received))
		copy(out.Assembly.Received, m.Assembly.Received)
		out.Assembly.Missing = make([]uint8, len(m.Assembly.Missing))
		copy(out.Assembly.Missing, m.Assembly.Missing)
	}
	return &out
}

// resultAssembly allocates exact byte/slice capacities. The caller has already
// reserved its final backing and the temporary concatenation backing together.
func resultAssembly(g *assembly, total uint8, incoming *Message, conflict bool) AssemblyInfo {
	count, size := 0, 0
	for i := 1; i <= int(total); i++ {
		p := g.parts[uint8(i)]
		if incoming != nil && incoming.Concat.Part == uint8(i) {
			p = incoming
		}
		if p != nil {
			count++
			size += len(p.Text)
		}
	}
	info := AssemblyInfo{ID: strings.Clone(g.id), Status: AssemblyPending, Received: make([]uint8, 0, count), Missing: make([]uint8, 0, int(total)-count)}
	backing := make([]byte, 0, size)
	for i := 1; i <= int(total); i++ {
		p := g.parts[uint8(i)]
		if incoming != nil && incoming.Concat.Part == uint8(i) {
			p = incoming
		}
		if p != nil {
			info.Received = append(info.Received, uint8(i))
			backing = append(backing, p.Text...)
		} else {
			info.Missing = append(info.Missing, uint8(i))
		}
	}
	info.Text = string(backing)
	if len(info.Missing) == 0 {
		info.Status = AssemblyComplete
	}
	if conflict {
		info.Status = AssemblyConflict
	}
	return info
}

func assemblyOutputCost(g *assembly, total uint8, incoming *Message) (retentionCost, error) {
	c := retentionCost{metadata: uint64(len(g.id)) + uint64(total) + uint64(len(AssemblyResourceLimited))}
	for i := 1; i <= int(total); i++ {
		p := g.parts[uint8(i)]
		if incoming != nil && incoming.Concat.Part == uint8(i) {
			p = incoming
		}
		if p != nil {
			if err := c.add(2*uint64(len(p.Text)), 0); err != nil {
				return retentionCost{}, err
			}
		}
	}
	return c, nil
}

func reserveCost(owner *sipretention.Owner, c retentionCost) (*sipretention.Lease, error) {
	return owner.TryReserve(c.payload, c.metadata)
}

// AddRetained returns a detached result and its ownership token. Callers must
// release the token after their last access, including on duplicates/conflicts.
// Shared-budget refusal leaves existing groups unchanged. Local configured
// limits retain their established resource_limited result behavior.
func (a *Assembler) AddRetained(scope string, m *Message, now time.Time) (*Message, *sipretention.Lease, error) {
	return a.AddRetainedQualified(scope, [sha256.Size]byte{}, m, now)
}

// AddRetainedQualified additionally isolates lookup by a checked path digest
// while keeping the public assembly ID in the original scope's namespace.
func (a *Assembler) AddRetainedQualified(scope string, path [sha256.Size]byte, m *Message, now time.Time) (result *Message, retention *sipretention.Lease, resultErr error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = true
	defer func() {
		if resultErr != nil {
			a.stats.ResourceLimited++
		}
	}()
	if a.owner == nil { // Legacy allocations have no capture quota to transfer.
		a.mu.Unlock()
		out := a.add("", scope, path, m, now, false)
		a.mu.Lock()
		return out, nil, nil
	}
	if m == nil {
		return nil, nil, nil
	}
	a.expireDiscardLocked(now)
	// GroupKey's quoted encoding can expand each input byte to six bytes.
	// Reserve that source-derived workspace before fmt/hash/string allocation.
	keyBytes := uint64(len(scope)) + uint64(len(m.Direction)) + uint64(len(m.From)) + uint64(len(m.To))
	if keyBytes > (math.MaxUint64-512)/6 {
		return nil, nil, sipretention.ErrTooLarge
	}
	keyWork, err := a.owner.TryReserve(0, 6*keyBytes+512)
	if err != nil {
		return nil, nil, err
	}
	defer keyWork.Release()
	publicKey := retainedGroupKey(scope, m)
	key := qualifiedGroupKey(publicKey, path)
	var g *assembly
	if key != "" {
		g = a.groups[key]
	}
	valid := m.Status == StatusDecoded && m.Assembly.Status != AssemblyComplete && m.Concat != nil && m.Concat.Total > 0 && m.Concat.Part > 0 && m.Concat.Part <= m.Concat.Total && (m.Concat.ReferenceBits == 8 || m.Concat.ReferenceBits == 16)
	var conflict, duplicate bool
	if valid && g != nil {
		var exemplar *Message
		for _, part := range g.parts {
			exemplar = part
			break
		}
		conflict = g.conflict || m.Concat.Total != g.total || exemplar.Encoding != m.Encoding || exemplar.DCS != m.DCS || exemplar.PID != m.PID || !bytes.Equal(exemplar.Header, m.Header)
		if prior := g.parts[m.Concat.Part]; prior != nil {
			duplicate = true
			conflict = conflict || prior.Text != m.Text
		}
	}
	localLimited := a.closed || valid && (int(m.Concat.Total) > a.config.MaxSegments || g == nil && len(a.groups) >= a.config.MaxAssemblies || !duplicate && !conflict && retainedBytes(m) > a.config.MaxBytes-a.stats.Bytes)
	willAdd := valid && key != "" && !localLimited && !duplicate && !conflict
	fresh := willAdd && g == nil
	resultCost := messageCost(m, true)
	if valid && key != "" && (g != nil || willAdd) {
		planned := g
		var placeholder assembly
		if planned == nil {
			placeholder.id = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx:00000000000000000000:00000000000000000000"
			placeholder.total = m.Concat.Total
			planned = &placeholder
		}
		var incoming *Message
		if willAdd {
			incoming = m
		}
		extra, e := assemblyOutputCost(planned, planned.total, incoming)
		if e != nil {
			return nil, nil, e
		}
		if e = resultCost.add(extra.payload, extra.metadata); e != nil {
			return nil, nil, e
		}
	} else if valid && key == "" {
		if e := resultCost.add(0, uint64(m.Concat.Total)); e != nil {
			return nil, nil, e
		}
	}
	output, err := reserveCost(a.owner, resultCost)
	if err != nil {
		return nil, nil, err
	}
	keepOutput := false
	defer func() {
		if !keepOutput {
			output.Release()
		}
	}()
	var groupLease, partLease, mapLease *sipretention.Lease
	if willAdd {
		if fresh {
			groupLease, err = a.owner.TryReserve(0, uint64(unsafe.Sizeof(assembly{}))+64+106+logicalMapBytes(int(m.Concat.Total), uint64(unsafe.Sizeof(uint8(0)))+uint64(unsafe.Sizeof((*Message)(nil)))))
			if err != nil {
				return nil, nil, err
			}
			defer func() {
				if fresh {
					groupLease.Release()
				}
			}()
		}
		partCost := messageCost(m, false)
		partLease, err = reserveCost(a.owner, partCost)
		if err != nil {
			return nil, nil, err
		}
	}
	if fresh && len(a.groups)+1 > a.mapCapacity {
		mapLease, err = a.owner.TryReserve(0, logicalMapBytes(len(a.groups)+1, uint64(unsafe.Sizeof(""))+uint64(unsafe.Sizeof((*assembly)(nil)))))
		if err != nil {
			partLease.Release()
			return nil, nil, err
		}
	}
	out := cloneMessageOwned(m, true)
	if a.closed {
		a.stats.ResourceLimited++
		out.Assembly.Status = AssemblyResourceLimited
	} else if m.Status != StatusDecoded || m.Assembly.Status == AssemblyComplete {
	} else if m.Concat == nil {
		out.Assembly = AssemblyInfo{Status: AssemblyComplete, Text: out.Text}
	} else if !valid {
		out.Assembly.Status = AssemblyConflict
	} else if key == "" {
		out.Assembly = AssemblyInfo{Status: AssemblyPending, Text: out.Text, Received: make([]uint8, 1), Missing: make([]uint8, 0, int(m.Concat.Total)-1)}
		out.Assembly.Received[0] = m.Concat.Part
		for i := 1; i <= int(m.Concat.Total); i++ {
			if uint8(i) != m.Concat.Part {
				out.Assembly.Missing = append(out.Assembly.Missing, uint8(i))
			}
		}
	} else if conflict || duplicate {
		if conflict && !g.conflict {
			g.conflict = true
			a.stats.Conflicts++
		}
		out.Assembly = resultAssembly(g, g.total, nil, g.conflict)
	} else if localLimited {
		a.stats.ResourceLimited++
		if g != nil {
			out.Assembly = resultAssembly(g, g.total, nil, g.conflict)
			a.remove(key, g)
		}
		out.Assembly.Status = AssemblyResourceLimited
	} else {
		if fresh {
			if mapLease != nil {
				next := make(map[string]*assembly, len(a.groups)+1)
				for oldKey, oldGroup := range a.groups {
					next[oldKey] = oldGroup
				}
				a.mapRetention.Release()
				a.mapRetention = mapLease
				a.mapCapacity = len(a.groups) + 1
				a.groups = next
			}
			a.sequence++
			g = &assembly{id: fmt.Sprintf("%s:%d:%d", publicKey, now.UnixNano(), a.sequence), start: now, parts: make(map[uint8]*Message, int(m.Concat.Total)), retention: groupLease, total: m.Concat.Total}
			fresh = false
			a.groups[strings.Clone(key)] = g
			a.stats.Assemblies++
		}
		part := cloneMessageOwned(m, false)
		g.parts[m.Concat.Part] = part
		g.partRetention[m.Concat.Part] = partLease
		size := retainedBytes(m)
		g.bytes += size
		a.stats.Bytes += size
		a.stats.Segments++
		out.Assembly = resultAssembly(g, g.total, nil, g.conflict)
	}
	keepOutput = true
	return out, output, nil
}

func (a *Assembler) expireDiscardLocked(now time.Time) {
	for key, g := range a.groups {
		if !now.Before(g.start.Add(a.config.Lifetime)) {
			a.remove(key, g)
			a.stats.Expired++
		}
	}
}

// ExpireDiscard retires state without allocating unused expiry previews.
func (a *Assembler) ExpireDiscard(now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = true
	a.expireDiscardLocked(now)
}

// ExpireRetained returns deterministic partial previews with one caller-owned
// lease. If preview admission fails, expired persistent state still retires.
func (a *Assembler) ExpireRetained(now time.Time) ([]*Message, *sipretention.Lease, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.started = true
	if a.owner == nil {
		return a.expire(now), nil, nil
	}
	var cost retentionCost
	count := 0
	for _, g := range a.groups {
		if now.Before(g.start.Add(a.config.Lifetime)) {
			continue
		}
		count++
		var exemplar *Message
		for i := 1; i <= int(g.total); i++ {
			if g.parts[uint8(i)] != nil {
				exemplar = g.parts[uint8(i)]
				break
			}
		}
		if exemplar != nil && (len(g.parts) != int(g.total) || g.conflict) {
			c := messageCost(exemplar, false)
			extra, err := assemblyOutputCost(g, g.total, nil)
			if err != nil {
				a.expireDiscardLocked(now)
				return nil, nil, err
			}
			if err = c.add(extra.payload, extra.metadata); err != nil {
				a.expireDiscardLocked(now)
				return nil, nil, err
			}
			if err = cost.add(c.payload, c.metadata); err != nil {
				a.expireDiscardLocked(now)
				return nil, nil, err
			}
		}
	}
	if count == 0 {
		return nil, nil, nil
	}
	// Sorting scratch owns copied keys independently of the retiring groups.
	// Capacity includes complete dedup groups that yield no expiry preview.
	if err := cost.add(0, uint64(count)*(64+uint64(unsafe.Sizeof(""))+uint64(unsafe.Sizeof((*Message)(nil))))); err != nil {
		a.expireDiscardLocked(now)
		return nil, nil, err
	}
	lease, err := reserveCost(a.owner, cost)
	if err != nil {
		a.expireDiscardLocked(now)
		return nil, nil, err
	}
	keys := make([]string, 0, count)
	for key, g := range a.groups {
		if !now.Before(g.start.Add(a.config.Lifetime)) {
			keys = append(keys, strings.Clone(key))
		}
	}
	sort.Strings(keys)
	results := make([]*Message, 0, count)
	for _, key := range keys {
		g := a.groups[key]
		if len(g.parts) != int(g.total) || g.conflict {
			var exemplar *Message
			for i := 1; i <= int(g.total); i++ {
				if g.parts[uint8(i)] != nil {
					exemplar = g.parts[uint8(i)]
					break
				}
			}
			if exemplar != nil {
				out := cloneMessageOwned(exemplar, false)
				out.Assembly = resultAssembly(g, g.total, nil, g.conflict)
				out.Assembly.Status = AssemblyExpired
				results = append(results, out)
			}
		}
		a.remove(key, g)
		a.stats.Expired++
	}
	return results, lease, nil
}

// The bounded path uses exact-capacity append encoding rather than fmt's
// temporary formatting buffers. It preserves GroupKey's byte representation.
func retainedGroupKey(scope string, m *Message) string {
	if m == nil || m.Concat == nil || scope == "" || m.From == "" && m.To == "" {
		return ""
	}
	size := 6*(len(scope)+len(m.Direction)+len(m.From)+len(m.To)) + 64
	backing := make([]byte, 0, size)
	for i, text := range []string{scope, string(m.Direction), m.From, m.To} {
		if i != 0 {
			backing = append(backing, '|')
		}
		backing = strconv.AppendQuote(backing, text)
	}
	backing = append(backing, '|')
	backing = strconv.AppendUint(backing, uint64(m.Concat.Reference), 10)
	backing = append(backing, '|')
	backing = strconv.AppendUint(backing, uint64(m.Concat.ReferenceBits), 10)
	sum := sha256.Sum256(backing)
	return hex.EncodeToString(sum[:])
}

// Logical maps charge two full slot generations plus an empty spare slot per
// group of eight. That bounds replacement/rehash coexistence without treating
// allocator bookkeeping or process RSS as active protocol ownership.
func logicalMapBytes(entries int, entryBytes uint64) uint64 {
	slots := uint64(entries) + uint64(entries+7)/8 + 8
	return 2 * (48 + slots*(entryBytes+1))
}
