package payloadbudget

import (
	"math"
	"sort"
)

// Active intervals are disjoint. An overlap proves that two views share live Go
// backing storage. Redirected nodes are retained only by outstanding old leases;
// the pool indexes current roots, never historical allocations.
type allocation struct {
	key              allocationKey
	data             []byte
	refs             uint64
	serial, priority uint64
	left, right      *allocation
	mergedInto       *allocation
}

func (a *allocation) root() *allocation {
	root := a
	for root.mergedInto != nil {
		root = root.mergedInto
	}
	for a.mergedInto != nil {
		next := a.mergedInto
		a.mergedInto = root
		a = next
	}
	return root
}
func (k allocationKey) valid() bool         { return k.length <= uint64(^uintptr(0)-k.address) }
func (k allocationKey) end() uintptr        { return k.address + uintptr(k.length) }
func rotateLeft(a *allocation) *allocation  { b := a.right; a.right = b.left; b.left = a; return b }
func rotateRight(a *allocation) *allocation { b := a.left; a.left = b.right; b.right = a; return b }
func insertInterval(tree, node *allocation) *allocation {
	if tree == nil {
		return node
	}
	if node.key.address < tree.key.address {
		tree.left = insertInterval(tree.left, node)
		if tree.left.priority < tree.priority {
			tree = rotateRight(tree)
		}
	} else {
		tree.right = insertInterval(tree.right, node)
		if tree.right.priority < tree.priority {
			tree = rotateLeft(tree)
		}
	}
	return tree
}
func removeInterval(tree *allocation, start uintptr) *allocation {
	if tree == nil {
		return nil
	}
	if start < tree.key.address {
		tree.left = removeInterval(tree.left, start)
	} else if start > tree.key.address {
		tree.right = removeInterval(tree.right, start)
	} else {
		if tree.left == nil {
			return tree.right
		}
		if tree.right == nil {
			return tree.left
		}
		if tree.left.priority < tree.right.priority {
			tree = rotateRight(tree)
			tree.right = removeInterval(tree.right, start)
		} else {
			tree = rotateLeft(tree)
			tree.left = removeInterval(tree.left, start)
		}
	}
	return tree
}
func overlaps(tree *allocation, key allocationKey, out *[]*allocation) {
	if tree == nil {
		return
	}
	if tree.key.end() <= key.address {
		overlaps(tree.right, key, out)
		return
	}
	if tree.key.address >= key.end() {
		overlaps(tree.left, key, out)
		return
	}
	overlaps(tree.left, key, out)
	*out = append(*out, tree)
	overlaps(tree.right, key, out)
}
func intervalPriority(n uint64) uint64 {
	n += 0x9e3779b97f4a7c15
	n = (n ^ (n >> 30)) * 0xbf58476d1ce4e5b9
	n = (n ^ (n >> 27)) * 0x94d049bb133111eb
	return n ^ (n >> 31)
}

type intervalItem struct {
	key  allocationKey
	data []byte
	node *allocation
}
type allocationGroup struct {
	key   allocationKey
	data  []byte
	nodes []*allocation
	refs  uint64
}

// planArrays validates all counter/refcount arithmetic without changing roots.
func (p *Pool) planArrays(arrays [][]byte) ([]allocationGroup, uint64, error) {
	items := make([]intervalItem, 0, len(arrays))
	seen := make(map[*allocation]bool)
	var requested []allocationKey
	for _, array := range arrays {
		if len(array) == 0 {
			continue
		}
		key := keyFor(array)
		if !key.valid() {
			return nil, 0, ErrTooLarge
		}
		requested = append(requested, key)
		items = append(items, intervalItem{key: key, data: array})
		var found []*allocation
		overlaps(p.tree, key, &found)
		for _, node := range found {
			if !seen[node] {
				seen[node] = true
				items = append(items, intervalItem{key: node.key, data: node.data, node: node})
			}
		}
	}
	// A packet which can never fit is distinct from temporarily full admission.
	sort.Slice(requested, func(i, j int) bool { return requested[i].address < requested[j].address })
	var total uint64
	var last allocationKey
	for i, key := range requested {
		if i == 0 || key.address >= last.end() {
			if key.length > p.limit-total {
				return nil, 0, ErrTooLarge
			}
			total += key.length
			last = key
		} else if key.end() > last.end() {
			delta := uint64(key.end() - last.end())
			if delta > p.limit-total {
				return nil, 0, ErrTooLarge
			}
			total += delta
			last.length = uint64(key.end() - last.address)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].key.address < items[j].key.address })
	groups := make([]allocationGroup, 0, len(arrays))
	for _, item := range items {
		if len(groups) == 0 || item.key.address >= groups[len(groups)-1].key.end() {
			groups = append(groups, allocationGroup{key: item.key, data: item.data})
		} else if item.key.end() > groups[len(groups)-1].key.end() {
			group := &groups[len(groups)-1]
			group.key.length = uint64(item.key.end() - group.key.address)
		}
		if item.node != nil {
			group := &groups[len(groups)-1]
			if item.node.refs > math.MaxUint64-group.refs {
				return nil, 0, ErrFull
			}
			group.refs += item.node.refs
			group.nodes = append(group.nodes, item.node)
		}
	}
	var needed uint64
	for _, group := range groups {
		if group.refs == math.MaxUint64 {
			return nil, 0, ErrFull
		}
		existing := uint64(0)
		for _, node := range group.nodes {
			existing += node.key.length
		}
		delta := group.key.length - existing
		if delta > p.limit-needed {
			return nil, 0, ErrTooLarge
		}
		needed += delta
	}
	return groups, needed, nil
}
func (p *Pool) commitGroups(groups []allocationGroup) *Lease {
	lease := &Lease{pool: p}
	if len(groups) <= len(lease.inline) {
		lease.nodes = lease.inline[:len(groups)]
	} else {
		lease.nodes = make([]*allocation, len(groups))
	}
	for i, group := range groups {
		var root *allocation
		// The oldest root wins: redirects never grow with subsequently admitted
		// history while an old lease remains alive.
		for _, node := range group.nodes {
			p.tree = removeInterval(p.tree, node.key.address)
			delete(p.allocations, node.key)
			if root == nil || node.serial < root.serial {
				root = node
			}
		}
		if root == nil {
			p.nextSerial++
			root = &allocation{serial: p.nextSerial, priority: intervalPriority(p.nextSerial)}
		}
		for _, node := range group.nodes {
			if node != root {
				node.mergedInto = root
				node.left, node.right = nil, nil
				node.data = nil
			}
		}
		root.key, root.data, root.refs = group.key, group.data, group.refs+1
		root.left, root.right = nil, nil
		p.tree = insertInterval(p.tree, root)
		p.allocations[root.key] = root
		lease.nodes[i] = root
	}
	return lease
}
