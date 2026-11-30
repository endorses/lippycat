package bpfutil

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/google/gopacket/pcap"
)

// ErrLivePredicateUnsupported means independently compiled clauses could not be
// represented exactly in one bounded classic BPF program on this source.
var ErrLivePredicateUnsupported = errors.New("independent capture predicates cannot be represented exactly on this live source")

type nativeInstruction = pcap.BPFInstruction

const (
	bpfClassMask = 0x07
	bpfJump      = 0x05
	bpfReturn    = 0x06
	bpfRetK      = 0x06
	bpfJA        = 0x05
	bpfJEQK      = 0x15
	bpfJGTK      = 0x25
	bpfJGEK      = 0x35
	bpfJSETK     = 0x45
	bpfLoadImm   = 0x00
	bpfLoadXImm  = 0x01
	bpfStore     = 0x02
	bpfLoadMem   = 0x60
	bpfLoadXMem  = 0x61
	bpfLoadLen   = 0x80
	bpfLoadXLen  = 0x81
)

// CompileLive compiles each original clause using the same source compiler.
// The result returns that compiler's snapshot length on acceptance. A lone
// clause retains the complete native language. Multiple clauses are linked
// only when the instruction flow preserves independent native execution,
// including implicit rejection on a truncated packet.
func (p Predicate) CompileLive(compile func(string) ([]pcap.BPFInstruction, error)) ([]pcap.BPFInstruction, error) {
	count := len(p.All) + len(p.Any)
	if count == 0 {
		return compileLiveClause("", compile)
	}
	var all, anyOf [][]nativeInstruction
	var pending error
	unique := 0
	for _, family := range []struct {
		clauses []string
		target  *[][]nativeInstruction
	}{{p.All, &all}, {p.Any, &anyOf}} {
		seen := make(map[string]bool)
		for _, clause := range family.clauses {
			if strings.TrimSpace(clause) == "" || strings.IndexByte(clause, 0) >= 0 {
				return nil, errors.New("invalid empty or NUL capture predicate")
			}
			if seen[clause] {
				continue
			}
			seen[clause] = true
			unique++
			program, err := compileLiveClause(clause, compile)
			if count == 1 {
				return program, err
			}
			if errors.Is(err, ErrContextRequired) || errors.Is(err, ErrLiveCaptureRequired) {
				// A missing netmask or live extension must not hide a definite
				// syntax error in another independently authored clause.
				if !errors.Is(pending, err) {
					pending = errors.Join(pending, err)
				}
				continue
			}
			if err != nil {
				return nil, err
			}
			if unique <= pcap.MaxBpfInstructions {
				*family.target = append(*family.target, program)
			}
		}
	}
	if pending != nil {
		return nil, pending
	}
	if unique > pcap.MaxBpfInstructions {
		return nil, ErrLivePredicateUnsupported
	}
	return linkPredicates(all, anyOf)
}

func compileLiveClause(clause string, compile func(string) ([]nativeInstruction, error)) ([]nativeInstruction, error) {
	program, err := compile(clause)
	switch {
	case err == nil:
		return program, nil
	case errors.Is(err, io.EOF):
		return nil, io.EOF
	case errors.Is(err, context.Canceled):
		return nil, context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return nil, context.DeadlineExceeded
	case compilerNeedsContext(err):
		return nil, ErrContextRequired
	case compilerNeedsLiveCapture(err):
		return nil, ErrLiveCaptureRequired
	default:
		return nil, errors.New("capture predicate is invalid for the input link type")
	}
}

// A node has one ordinary successor, two conditional successors, or is a return.
// Successors are constructed first, so all edges lead to smaller node IDs.
type liveNode struct {
	instruction nativeInstruction
	next, other int
}

type liveGraph struct {
	nodes    []liveNode
	ids      map[liveNode]int
	rejected bool
	scratch  uint16
	snaplen  uint32
}

func (g *liveGraph) node(in nativeInstruction, next, other int) int {
	if in.Code&bpfClassMask == bpfJump && next == other {
		return next
	}
	n := liveNode{in, next, other}
	if id, ok := g.ids[n]; ok {
		return id
	}
	if len(g.nodes) >= pcap.MaxBpfInstructions {
		g.rejected = true
		return 0
	}
	id := len(g.nodes)
	g.nodes = append(g.nodes, n)
	g.ids[n] = id
	return id
}

func (g *liveGraph) check(program []nativeInstruction) bool {
	if len(program) == 0 || len(program) > pcap.MaxBpfInstructions {
		return false
	}
	for i, in := range program {
		switch in.Code {
		case bpfJA:
			if uint64(in.K) >= uint64(len(program)-i-1) {
				return false
			}
		case bpfLoadMem, bpfLoadXMem:
			if in.K >= 16 {
				return false
			}
			g.scratch |= 1 << in.K
		}
		// Linux SKF_AD_RANDOM is a fresh observation on every access.
		if in.Code&0xe7 == 0x20 && in.K == 0xfffff038 {
			return false
		}
		switch in.Code & bpfClassMask {
		case bpfReturn:
			if in.Code != bpfRetK || (in.K != 0 && g.snaplen != 0 && g.snaplen != in.K) {
				return false
			}
			if in.K != 0 {
				g.snaplen = in.K
			}
		case bpfJump:
			if in.Code != bpfJA && (int(in.Jt) >= len(program)-i-1 || int(in.Jf) >= len(program)-i-1) {
				return false
			}
		default:
			if i+1 == len(program) {
				return false
			}
		}
	}
	return true
}

func linkPredicates(all, anyOf [][]nativeInstruction) ([]nativeInstruction, error) {
	g := liveGraph{ids: make(map[liveNode]int)}
	for _, family := range [][][]nativeInstruction{all, anyOf} {
		for _, program := range family {
			if !g.check(program) {
				return nil, ErrLivePredicateUnsupported
			}
		}
	}
	reject := g.node(nativeInstruction{Code: bpfRetK}, -1, -1)
	accept := g.node(nativeInstruction{Code: bpfRetK, K: g.snaplen}, -1, -1)
	root := accept
	if len(anyOf) > 0 {
		var total, packet [][]nativeInstruction
		for _, program := range anyOf {
			if usesOnlyLengthAndConstants(program) {
				total = append(total, program)
			} else {
				packet = append(packet, program)
			}
		}
		root = reject
		switch len(packet) {
		case 0:
		case 1:
			root = g.copyProgram(packet[0], accept, reject, nil)
		default:
			u := liveUnion{graph: &g, programs: packet, seen: make(map[string]int), accept: accept, reject: reject}
			root = u.join(make([]int, len(packet)), accumulatorFact{})
		}
		for _, program := range total {
			root = g.copyProgram(program, accept, g.restart(root), nil)
		}
	}
	for i := len(all) - 1; i >= 0; i-- {
		root = g.copyProgram(all[i], g.restart(root), reject, nil)
	}
	if g.rejected {
		return nil, ErrLivePredicateUnsupported
	}
	return g.assemble(root)
}

func usesOnlyLengthAndConstants(program []nativeInstruction) bool {
	for _, in := range program {
		switch in.Code {
		case bpfLoadImm, bpfLoadXImm, bpfLoadLen, bpfLoadXLen:
		default:
			if in.Code&bpfClassMask != bpfJump && in.Code != bpfRetK {
				return false
			}
		}
	}
	return true
}

// restart gives the next independent program fresh registers and scratch.
func (g *liveGraph) restart(next int) int {
	if g.nodes[next].instruction.Code == bpfRetK {
		return next
	}
	for i := uint32(0); i < 16; i++ {
		if g.scratch&(1<<i) != 0 {
			next = g.node(nativeInstruction{Code: bpfStore, K: i}, next, -1)
		}
	}
	next = g.node(nativeInstruction{Code: bpfLoadXImm}, next, -1)
	return g.node(nativeInstruction{Code: bpfLoadImm}, next, -1)
}

func (g *liveGraph) copyProgram(program []nativeInstruction, accept, reject int, transform func(pc int, in nativeInstruction, next int) int) int {
	targets := make([]int, len(program))
	for pc := len(program) - 1; pc >= 0; pc-- {
		in := program[pc]
		switch {
		case in.Code == bpfRetK:
			targets[pc] = reject
			if in.K != 0 {
				targets[pc] = accept
			}
		case in.Code == bpfJA:
			targets[pc] = targets[pc+1+int(in.K)]
		case in.Code&bpfClassMask == bpfJump:
			yes, no := targets[pc+1+int(in.Jt)], targets[pc+1+int(in.Jf)]
			in.Jt, in.Jf = 0, 0
			targets[pc] = g.node(in, yes, no)
		case transform != nil:
			targets[pc] = transform(pc, in, targets[pc+1])
		default:
			targets[pc] = g.node(in, targets[pc+1], -1)
		}
	}
	return targets[0]
}

type accumulatorFact struct {
	value uint32
	known bool
}

func (a accumulatorFact) comparison(in nativeInstruction) (bool, bool) {
	if !a.known {
		return false, false
	}
	switch in.Code {
	case bpfJEQK:
		return a.value == in.K, true
	case bpfJGTK:
		return a.value > in.K, true
	case bpfJGEK:
		return a.value >= in.K, true
	case bpfJSETK:
		return a.value&in.K != 0, true
	default:
		return false, false
	}
}

type liveUnion struct {
	graph          *liveGraph
	programs       [][]nativeInstruction
	seen           map[string]int
	accept, reject int
}

// All surviving arms have identical A, X and scratch at every join. Conditional
// jumps can advance individual arms without changing registers or touching the
// frame. Before any load (or other register mutation), every surviving arm must
// agree on that instruction. Thus even a VM-wide implicit rejection is correct:
// every remaining standalone arm would fail on exactly that same operation.
func (u *liveUnion) join(pcs []int, a accumulatorFact) int {
	if u.graph.rejected {
		return u.reject
	}
	var pending nativeInstruction
	haveJump, alive := false, false
	for i, pc := range pcs {
		for pc >= 0 {
			in := u.programs[i][pc]
			if in.Code == bpfRetK {
				if in.K != 0 {
					return u.accept
				}
				pc = -1
				break
			}
			if in.Code == bpfJA {
				pc += 1 + int(in.K)
				continue
			}
			if value, known := a.comparison(in); known {
				if value {
					pc += 1 + int(in.Jt)
				} else {
					pc += 1 + int(in.Jf)
				}
				continue
			}
			alive = true
			if !haveJump && in.Code&bpfClassMask == bpfJump {
				haveJump = true
				pending = in
			}
			break
		}
		pcs[i] = pc
	}
	if !alive {
		return u.reject
	}
	key := make([]byte, 5, 5+2*len(pcs))
	if a.known {
		key[0] = 1
		binary.LittleEndian.PutUint32(key[1:], a.value)
	}
	for _, pc := range pcs {
		key = binary.LittleEndian.AppendUint16(key, uint16(pc+1))
	}
	if id, ok := u.seen[string(key)]; ok {
		return id
	}
	if len(u.seen) >= pcap.MaxBpfInstructions {
		u.graph.rejected = true
		return u.reject
	}
	// Reserve the state before recursion to bound both the stack and graph.
	u.seen[string(key)] = u.reject
	var id int
	if haveJump {
		yes, no := slices.Clone(pcs), pcs
		for i, pc := range pcs {
			if pc < 0 {
				continue
			}
			in := u.programs[i][pc]
			if in.Code == pending.Code && in.K == pending.K {
				yes[i] += 1 + int(in.Jt)
				no[i] += 1 + int(in.Jf)
			}
		}
		match := a
		if pending.Code == bpfJEQK {
			match = accumulatorFact{pending.K, true}
		}
		pending.Jt, pending.Jf = 0, 0
		id = u.graph.node(pending, u.join(yes, match), u.join(no, a))
	} else {
		found := false
		for i, pc := range pcs {
			if pc < 0 {
				continue
			}
			in := u.programs[i][pc]
			if found && in != pending {
				u.graph.rejected = true
				return u.reject
			}
			found = true
			pending = in
			pcs[i]++
		}
		id = u.graph.node(pending, u.join(pcs, accumulatorFact{}), -1)
	}
	u.seen[string(key)] = id
	return id
}

func (g *liveGraph) assemble(root int) ([]nativeInstruction, error) {
	reachable := make([]bool, root+1)
	reachable[root] = true
	for i := root; i >= 0; i-- {
		if !reachable[i] {
			continue
		}
		n := g.nodes[i]
		if n.next >= 0 {
			reachable[n.next] = true
		}
		if n.other >= 0 {
			reachable[n.other] = true
		}
	}
	// Emit from tail to head; all jump destinations already have a location.
	start := make([]int, root+1)
	var reversed []nativeInstruction
	offset := func(target int) int { return len(reversed) - start[target] }
	jump := func(target int) {
		reversed = append(reversed, nativeInstruction{Code: bpfJA, K: uint32(offset(target))})
	}
	for i, n := range g.nodes[:root+1] {
		if !reachable[i] {
			continue
		}
		in := n.instruction
		switch {
		case n.other >= 0:
			y, z := offset(n.next), offset(n.other)
			if y <= 255 && z <= 255 {
				in.Jt, in.Jf = uint8(y), uint8(z)
			} else {
				jump(n.other)
				jump(n.next)
				in.Jt, in.Jf = 0, 1
			}
		case n.next >= 0 && offset(n.next) != 0:
			jump(n.next)
		}
		reversed = append(reversed, in)
		start[i] = len(reversed)
		if len(reversed) > pcap.MaxBpfInstructions {
			return nil, ErrLivePredicateUnsupported
		}
	}
	slices.Reverse(reversed)
	return reversed, nil
}
