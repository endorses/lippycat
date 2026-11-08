package payloadbudget

import (
	"math"
	"runtime"
	"sort"
)

// UnionBytes measures simultaneous immutable views without consulting existing
// reservations. Overlapping views count once; independent arrays count fully.
func UnionBytes(arrays ...[]byte) (uint64, error) {
	defer runtime.KeepAlive(arrays)
	keys := make([]allocationKey, 0, len(arrays))
	for _, array := range arrays {
		if len(array) == 0 {
			continue
		}
		key := keyFor(array)
		if !key.valid() {
			return 0, ErrTooLarge
		}
		keys = append(keys, key)
	}
	return unionKeys(keys)
}

// UnionBytes includes the canonical extents retained by this live lease. A
// redirected root can retain a wider interval than the lease's original view.
func (l *Lease) UnionBytes(arrays ...[]byte) (uint64, error) {
	defer runtime.KeepAlive(arrays)
	if l == nil {
		return UnionBytes(arrays...)
	}
	l.pool.mu.Lock()
	defer l.pool.mu.Unlock()
	keys := make([]allocationKey, 0, len(arrays)+int(l.count))
	for i := uint8(0); i < l.count; i++ {
		keys = append(keys, l.nodes[i].root().key)
	}
	for _, array := range arrays {
		if len(array) == 0 {
			continue
		}
		key := keyFor(array)
		if !key.valid() {
			return 0, ErrTooLarge
		}
		keys = append(keys, key)
	}
	return unionKeys(keys)
}

func unionKeys(keys []allocationKey) (uint64, error) {
	sort.Slice(keys, func(i, j int) bool { return keys[i].address < keys[j].address })
	var total uint64
	var end uintptr
	for i, key := range keys {
		added := key.length
		if i > 0 && key.address < end {
			if key.end() <= end {
				continue
			}
			added = uint64(key.end() - end)
		}
		if added > math.MaxUint64-total {
			return 0, ErrTooLarge
		}
		total += added
		end = key.end()
	}
	return total, nil
}

// Changes snapshots the next release or retirement notification. Take this
// snapshot before trying admission so a concurrent release cannot be missed.
func (p *Pool) Changes() <-chan struct{} {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.changed
}
