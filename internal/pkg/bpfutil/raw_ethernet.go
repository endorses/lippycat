package bpfutil

import (
	"math"
	"slices"

	"github.com/google/gopacket/pcap"
	"golang.org/x/net/bpf"
)

const (
	linuxSocketAncillaryOffset = 0xfffff000 // Linux SKF_AD_OFF (-0x1000)

	loadWord    = 0x20
	loadHalf    = 0x28
	loadByte    = 0x30
	loadMSH     = 0xb1
	storeX      = 0x03
	tax         = 0x07
	txa         = 0x87
	addK        = 0x04
	subK        = 0x14
	shiftLeftK  = 0x64
	shiftRightK = 0x74
	andK        = 0x54
	orX         = 0x4c
)

// ForRawEthernetKernel translates a wire-view libpcap program for Linux
// SOCK_RAW/AF_PACKET. Linux may supply the outer four-byte VLAN tag as socket
// metadata, while leaving every inner tag in the packet. A metadata test
// chooses between the native and reconstructed coordinate systems before
// admission. Call this once, after independent clause composition.
func ForRawEthernetKernel(program []pcap.BPFInstruction) ([]pcap.BPFInstruction, error) {
	g := liveGraph{ids: make(map[liveNode]int)}
	if !g.check(program) {
		return nil, ErrLivePredicateUnsupported
	}
	wire := ethernetWire{graph: &g, saved: -1, accum: -1}
	var used uint16
	for _, in := range program {
		switch in.Code {
		case bpfLoadMem, bpfLoadXMem, bpfStore, storeX:
			if in.K >= 16 {
				return nil, ErrLivePredicateUnsupported
			}
			used |= 1 << in.K
		}
	}
	for i := 0; i < 16; i++ {
		if used&(1<<i) != 0 {
			continue
		}
		if wire.saved < 0 {
			wire.saved = i
		} else {
			wire.accum = i
			break
		}
	}
	reject := g.node(nativeInstruction{Code: bpfRetK}, -1, -1)
	accept := g.node(nativeInstruction{Code: bpfRetK, K: g.snaplen}, -1, -1)
	plain := g.copyProgram(program, accept, reject, nil)
	// Even a shared decision may need fewer skb bytes for a tagged snapshot.
	tagSnap := g.snaplen
	if tagSnap > 12 {
		tagSnap = max(uint32(12), tagSnap-4)
	}
	tagAccept := g.node(nativeInstruction{Code: bpfRetK, K: tagSnap}, -1, -1)
	maxX := boundIndex(program)
	tagged := g.copyProgram(program, tagAccept, reject, func(pc int, in nativeInstruction, next int) int {
		return wire.translate(in, maxX[pc], next)
	})
	if g.rejected {
		return nil, ErrLivePredicateUnsupported
	}
	if plain == tagged {
		return slices.Clone(program), nil
	}
	// The metadata probe overwrites A; native programs start with A=0.
	zero := nativeInstruction{Code: bpfLoadImm}
	root := g.node(nativeInstruction{Code: bpfJEQK}, g.node(zero, plain, -1), g.node(zero, tagged, -1))
	root = g.node(ancillary(bpf.ExtVLANTagPresent), root, -1)
	if g.rejected {
		return nil, ErrLivePredicateUnsupported
	}
	return g.assemble(root)
}

// A raw Linux socket treats some negative offsets as special addressing modes.
// Establish that indirect arithmetic cannot wrap into those coordinates in
// either program. Ordinary IPv4 port loads derive X from a four-bit IHL.
func boundIndex(program []nativeInstruction) []uint32 {
	incoming := make([]uint32, len(program))
	for pc, in := range program {
		value := incoming[pc]
		store := func(next int) { incoming[next] = max(incoming[next], value) }
		switch {
		case in.Code == bpfRetK:
		case in.Code == bpfJA:
			store(pc + 1 + int(in.K))
		case in.Code&bpfClassMask == bpfJump:
			store(pc + 1 + int(in.Jt))
			store(pc + 1 + int(in.Jf))
		default:
			switch {
			case in.Code == loadMSH:
				value = 60
			case in.Code == bpfLoadXImm:
				value = in.K
			case in.Code&bpfClassMask == 1 || in.Code == tax:
				value = math.MaxUint32
			}
			store(pc + 1)
		}
	}
	return incoming
}

type ethernetWire struct {
	graph        *liveGraph
	saved, accum int
}

func ancillary(extension bpf.Extension) nativeInstruction {
	// The classic extension returns its value as a host-order u32, including
	// TPID (ETH_P_8021Q/8021AD) and TCI.
	return nativeInstruction{Code: loadWord, K: linuxSocketAncillaryOffset + uint32(extension)}
}

func (w ethernetWire) sequence(next int, code ...nativeInstruction) int {
	for i := len(code) - 1; i >= 0; i-- {
		next = w.graph.node(code[i], next, -1)
	}
	return next
}

func (w ethernetWire) refuse() int {
	w.graph.rejected = true
	return 0
}

func (w ethernetWire) translate(in nativeInstruction, maxX uint32, next int) int {
	switch in.Code {
	case 0x6c, 0x7c: // LSH X, RSH X
		// Out-of-range register shifts have varied across native BPF
		// interpreters and JITs. Both coordinate systems must be exact.
		if maxX > 31 {
			return w.refuse()
		}
		return w.sequence(next, in)
	case shiftLeftK, shiftRightK:
		if in.K > 31 {
			return w.refuse()
		}
		return w.sequence(next, in)
	case bpfLoadLen:
		return w.sequence(next, in, nativeInstruction{Code: addK, K: 4})
	case bpfLoadXLen:
		if w.saved < 0 {
			return w.refuse()
		}
		return w.sequence(next,
			nativeInstruction{Code: bpfStore, K: uint32(w.saved)},
			nativeInstruction{Code: bpfLoadLen}, nativeInstruction{Code: addK, K: 4},
			nativeInstruction{Code: tax}, nativeInstruction{Code: bpfLoadMem, K: uint32(w.saved)},
		)
	case loadMSH:
		switch {
		case in.K > math.MaxInt32:
			return w.refuse()
		case in.K < 12:
			return w.sequence(next, in)
		case in.K >= 16:
			in.K -= 4
			return w.sequence(next, in)
		}
		if w.saved < 0 {
			return w.refuse()
		}
		next = w.sequence(next,
			nativeInstruction{Code: andK, K: 15}, nativeInstruction{Code: shiftLeftK, K: 2},
			nativeInstruction{Code: tax}, nativeInstruction{Code: bpfLoadMem, K: uint32(w.saved)},
		)
		next = w.fixed(loadByte, in.K, next)
		return w.sequence(next, nativeInstruction{Code: bpfStore, K: uint32(w.saved)})
	}
	if in.Code&bpfClassMask == 0 && (in.Code&0xe0 == 0x20 || in.Code&0xe0 == 0x40) {
		absolute := in.Code&^uint16(0x60) | 0x20
		size := absoluteLoadSize(absolute)
		if size == 0 || in.K > math.MaxInt32-size {
			return w.refuse()
		}
		if in.Code&0xe0 == 0x20 {
			return w.fixed(absolute, in.K, next)
		}
		if maxX > math.MaxInt32-size-in.K {
			return w.refuse()
		}
		if in.K >= 16 {
			in.K -= 4
			return w.sequence(next, in)
		}
		return w.indirect(in, absolute, size, next)
	}
	// The remaining standard instructions touch registers and scratch only.
	// Require an identified operation rather than assuming a future opcode
	// cannot consult packet bytes or a socket-specific extension.
	switch in.Code {
	case bpfLoadImm, bpfLoadXImm, bpfLoadMem, bpfLoadXMem, bpfStore, storeX, tax, txa:
		return w.sequence(next, in)
	case 0x04, 0x0c, 0x14, 0x1c, 0x24, 0x2c, 0x34, 0x3c, // ADD, SUB, MUL, DIV
		0x44, 0x4c, 0x54, 0x5c, 0x84, 0x94, 0x9c, 0xa4, 0xac: // OR, AND, NEG, MOD, XOR
		return w.sequence(next, in)
	}
	return w.refuse()
}

func (w ethernetWire) indirect(in nativeInstruction, absolute uint16, size uint32, next int) int {
	if w.saved < 0 {
		return w.refuse()
	}
	// A holds the virtual offset for the tests. X is unchanged on the prefix
	// and boundary cases. Restore it after shifting a post-tag indexed load.
	after := w.sequence(next,
		nativeInstruction{Code: subK, K: 4}, nativeInstruction{Code: tax},
		nativeInstruction{Code: in.Code}, nativeInstruction{Code: bpfLoadXMem, K: uint32(w.saved)},
	)
	boundary := after
	for offset := uint32(15); offset > 12-size; offset-- {
		at := w.fixed(absolute, offset, next)
		boundary = w.graph.node(nativeInstruction{Code: bpfJEQK, K: offset}, at, boundary)
	}
	before := w.sequence(next, in)
	position := w.graph.node(nativeInstruction{Code: bpfJGTK, K: 12 - size}, boundary, before)
	return w.sequence(position, nativeInstruction{Code: storeX, K: uint32(w.saved)}, nativeInstruction{Code: txa}, nativeInstruction{Code: addK, K: in.K})
}

func absoluteLoadSize(op uint16) uint32 {
	switch op {
	case loadByte:
		return 1
	case loadHalf:
		return 2
	case loadWord:
		return 4
	default:
		return 0
	}
}

func (w ethernetWire) fixed(op uint16, offset uint32, next int) int {
	size := absoluteLoadSize(op)
	switch {
	case offset+size <= 12:
		return w.sequence(next, nativeInstruction{Code: op, K: offset})
	case offset >= 16:
		return w.sequence(next, nativeInstruction{Code: op, K: offset - 4})
	case size == 1:
		return w.sequence(next, w.wireByte(offset)...)
	case size == 2 && (offset == 12 || offset == 14):
		ext := bpf.ExtVLANProto
		if offset == 14 {
			ext = bpf.ExtVLANTag
		}
		return w.sequence(next, nativeInstruction{Code: loadByte, K: 11}, ancillary(ext))
	}
	// A read straddling MAC data, TPID, TCI or the inner frame spans several
	// storage locations. Rebuild its big-endian value without changing X.
	if w.accum < 0 {
		return w.refuse()
	}
	code := []nativeInstruction{{Code: storeX, K: uint32(w.saved)}}
	code = append(code, w.wireByte(offset)...)
	for i := uint32(1); i < size; i++ {
		code = append(code, nativeInstruction{Code: shiftLeftK, K: 8}, nativeInstruction{Code: bpfStore, K: uint32(w.accum)})
		code = append(code, w.wireByte(offset+i)...)
		code = append(code, nativeInstruction{Code: tax}, nativeInstruction{Code: bpfLoadMem, K: uint32(w.accum)}, nativeInstruction{Code: orX})
	}
	code = append(code, nativeInstruction{Code: bpfLoadXMem, K: uint32(w.saved)})
	return w.sequence(next, code...)
}

func (w ethernetWire) wireByte(offset uint32) []nativeInstruction {
	if offset < 12 {
		return []nativeInstruction{{Code: loadByte, K: offset}}
	}
	if offset >= 16 {
		return []nativeInstruction{{Code: loadByte, K: offset - 4}}
	}
	ext := bpf.ExtVLANProto
	if offset >= 14 {
		ext = bpf.ExtVLANTag
	}
	code := []nativeInstruction{{Code: loadByte, K: 11}, ancillary(ext)}
	if offset%2 == 0 {
		code = append(code, nativeInstruction{Code: shiftRightK, K: 8})
	}
	return append(code, nativeInstruction{Code: andK, K: 0xff})
}
