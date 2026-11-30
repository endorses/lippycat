package bpfutil

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/bpf"
)

// Substitute synthetic skb metadata in-place. Ordinary packet reads, captured
// length checks, wire length and the translated jumps use native libpcap's VM.
func metadataProgram(program []nativeInstruction, present bool, tpid, tci uint16) []nativeInstruction {
	result := append([]nativeInstruction(nil), program...)
	for i, in := range result {
		var value uint32
		switch in {
		case ancillary(bpf.ExtVLANTagPresent):
			if present {
				value = 1
			}
		case ancillary(bpf.ExtVLANProto):
			value = uint32(tpid)
		case ancillary(bpf.ExtVLANTag):
			value = uint32(tci)
		default:
			continue
		}
		result[i] = nativeInstruction{Code: bpfLoadImm, K: value}
	}
	return result
}

func TestRawEthernetAdmissionMatchesReconstructedVLANAtEveryPrefix(t *testing.T) {
	predicates := []Predicate{
		{All: []string{"ip"}},
		{All: []string{"tcp"}},
		{All: []string{"ether src 06:07:08:09:0a:0b"}},
		{All: []string{"vlan 37 and udp port 53"}},
		{Any: []string{"vlan and udp", "tcp"}},
		{All: []string{"vlan and vlan 11 and udp port 53"}},
		{Any: []string{"len = 84", "ether[19] = 1"}},
		{All: []string{"ether[11:4] = 0x0b8100a0"}},
		{All: []string{"ether[12:4] = 0x8100a025"}},
		{All: []string{"ether[14:4] = 0xa0250800"}},
	}
	for _, p := range predicates {
		t.Run(stringName(p), func(t *testing.T) {
			original, err := p.CompileOffline(layers.LinkTypeEthernet, 65535)
			require.NoError(t, err)
			native, err := p.CompileLive(compileEthernet)
			require.NoError(t, err)
			translated, err := ForRawEthernetKernel(native)
			require.NoError(t, err)
			for _, tpid := range []uint16{0x8100, 0x88a8} {
				for _, present := range []bool{false, true} {
					const tci = 0xa025
					filter, err := new(pcap.Handle).NewBPFInstructionFilter(metadataProgram(translated, present, tpid, tci))
					require.NoError(t, err)
					for _, innerTag := range []bool{false, true} {
						for _, proto := range []byte{6, 17} {
							raw := make([]byte, 80)
							for i := 0; i < 12; i++ {
								raw[i] = byte(i)
							}
							off := 14
							if innerTag {
								binary.BigEndian.PutUint16(raw[12:], 0x8100)
								binary.BigEndian.PutUint16(raw[14:], 11)
								off += 4
							}
							binary.BigEndian.PutUint16(raw[off-2:], 0x800)
							raw[off], raw[off+9] = 0x45, proto
							binary.BigEndian.PutUint16(raw[off+20:], 53)
							binary.BigEndian.PutUint16(raw[off+22:], 80)
							for caplen := 0; caplen <= len(raw); caplen++ {
								wire := append([]byte(nil), raw[:caplen]...)
								origlen := len(raw)
								if present {
									origlen += 4
									if caplen >= 12 {
										wire = append([]byte(nil), raw[:12]...)
										wire = binary.BigEndian.AppendUint16(wire, tpid)
										wire = binary.BigEndian.AppendUint16(wire, tci)
										wire = append(wire, raw[12:caplen]...)
									}
								}
								got := filter.Matches(gopacket.CaptureInfo{CaptureLength: caplen, Length: len(raw)}, raw[:caplen])
								want := original.Matches(gopacket.CaptureInfo{CaptureLength: len(wire), Length: origlen}, wire)
								if got != want {
									t.Fatalf("offloaded=%t tpid=%x inner VLAN=%t proto=%d caplen=%d got=%t want=%t", present, tpid, innerTag, proto, caplen, got, want)
								}
							}
						}
					}
				}
			}
		})
	}
}

func TestRawEthernetIndirectLoadsCrossEveryVLANBoundary(t *testing.T) {
	raw := make([]byte, 40)
	for i := range raw {
		raw[i] = byte(i + 1)
	}
	wire := append([]byte(nil), raw[:12]...)
	wire = append(wire, 0x88, 0xa8, 0x91, 0x23)
	wire = append(wire, raw[12:]...)
	for _, op := range []uint16{loadByte, loadHalf, loadWord} {
		for offset := 0; offset < 20; offset++ {
			var value uint32
			switch op {
			case loadByte:
				value = uint32(wire[offset])
			case loadHalf:
				value = uint32(binary.BigEndian.Uint16(wire[offset:]))
			case loadWord:
				value = binary.BigEndian.Uint32(wire[offset:])
			}
			native := []nativeInstruction{
				{Code: bpfLoadXImm, K: uint32(offset)}, {Code: op + 0x20}, // A = [X]
				{Code: bpfJEQK, K: value, Jf: 3}, {Code: txa}, {Code: bpfJEQK, K: uint32(offset), Jf: 1},
				{Code: bpfRetK, K: 200}, {Code: bpfRetK},
			}
			compiled, err := ForRawEthernetKernel(native)
			require.NoError(t, err)
			matcher, err := new(pcap.Handle).NewBPFInstructionFilter(metadataProgram(compiled, true, 0x88a8, 0x9123))
			require.NoError(t, err)
			require.True(t, matcher.Matches(gopacket.CaptureInfo{CaptureLength: len(raw), Length: len(raw)}, raw), fmt.Sprintf("op %x offset %d", op, offset))
		}
	}
}

func TestRawEthernetSnapshotLengthRequestsExactStrippedPrefix(t *testing.T) {
	for _, snaplen := range []uint32{1, 11, 12, 13, 14, 15, 16, 17, 18, 64, 65535} {
		program, err := ForRawEthernetKernel([]nativeInstruction{{Code: bpfRetK, K: snaplen}})
		require.NoError(t, err)
		for _, present := range []bool{false, true} {
			in := metadataProgram(program, present, 0x8100, 37)
			raw := make([]bpf.RawInstruction, len(in))
			for i, v := range in {
				raw[i] = bpf.RawInstruction{Op: v.Code, K: v.K, Jt: v.Jt, Jf: v.Jf}
			}
			ops, ok := bpf.Disassemble(raw)
			require.True(t, ok)
			vm, err := bpf.NewVM(ops)
			require.NoError(t, err)
			n, err := vm.Run(make([]byte, 64))
			require.NoError(t, err)
			want := int(snaplen)
			if present && want > 12 {
				want = max(12, want-4)
			}
			require.Equal(t, want, n)
		}
	}
}

func TestRawEthernetRefusesUnboundedIndirectAndForeignMetadata(t *testing.T) {
	for _, program := range [][]nativeInstruction{
		{{Code: bpfLoadXLen}, {Code: 0x40, K: 14}, {Code: bpfRetK, K: 64}},
		{{Code: loadWord, K: 0xfffff000}, {Code: bpfRetK, K: 64}},
		{{Code: bpfLoadXLen}, {Code: 0x6c}, {Code: bpfRetK, K: 64}},
		{{Code: shiftRightK, K: 32}, {Code: bpfRetK, K: 64}},
		{{Code: 0xb0}, {Code: bpfRetK, K: 64}}, // nonstandard packet load
	} {
		_, err := ForRawEthernetKernel(program)
		require.ErrorIs(t, err, ErrLivePredicateUnsupported)
	}
}
