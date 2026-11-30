package bpfutil

import (
	"encoding/binary"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

func compileEthernet(s string) ([]nativeInstruction, error) {
	return pcap.CompileBPFFilter(layers.LinkTypeEthernet, 65535, s)
}

func TestLivePredicatesMatchIndependentLibpcapAtEveryCaptureLength(t *testing.T) {
	for _, p := range []Predicate{
		{Any: []string{"vlan and udp", "tcp"}},
		{Any: []string{"tcp", "vlan and udp"}},
		{Any: []string{"udp", "tcp"}},
		{Any: []string{"ip", "tcp"}},
		{Any: []string{"port 80", "port 53"}},
		{Any: []string{"tcp port 80", "udp port 53"}},
		{Any: []string{"tcp dst port 80", "udp dst port 53"}},
		{Any: []string{"ether[80] = 1", "len = 100"}},
		{Any: []string{"len = 100", "ether[80] = 1"}},
		{All: []string{"ip", "not (tcp and port 55555)"}, Any: []string{"vlan and udp", "tcp"}},
		{All: []string{"vlan", "ip"}},
		{All: []string{"(vlan and udp) or tcp"}},
		{},
	} {
		t.Run(stringName(p), func(t *testing.T) {
			native, err := p.CompileLive(compileEthernet)
			require.NoError(t, err)
			joined, err := new(pcap.Handle).NewBPFInstructionFilter(native)
			require.NoError(t, err)
			standalone, err := p.CompileOffline(layers.LinkTypeEthernet, 65535)
			require.NoError(t, err)
			for _, ether := range []uint16{0x800, 0x86dd, 0x806} {
				for _, vlan := range []bool{false, true} {
					for _, proto := range []byte{6, 17, 44, 132, 1} {
						for _, ports := range [][2]uint16{{80, 53}, {53, 80}, {1, 53}, {2, 55555}} {
							b := make([]byte, 100)
							off := 14
							if vlan {
								binary.BigEndian.PutUint16(b[12:], 0x8100)
								off += 4
							}
							binary.BigEndian.PutUint16(b[off-2:], ether)
							trans := off + 20
							b[off], b[off+9] = 0x45, proto
							if ether == 0x86dd {
								b[off], b[off+6] = 0x60, proto
								trans = off + 40
								if proto == 44 {
									b[trans] = 17
									trans += 8
								}
							}
							binary.BigEndian.PutUint16(b[trans:], ports[0])
							binary.BigEndian.PutUint16(b[trans+2:], ports[1])
							for caplen := 0; caplen <= len(b); caplen++ {
								ci := gopacket.CaptureInfo{CaptureLength: caplen, Length: len(b)}
								got, want := joined.Matches(ci, b[:caplen]), standalone.Matches(ci, b[:caplen])
								if got != want {
									t.Fatalf("ethertype=%x vlan=%t proto=%d ports=%v caplen=%d got=%t want=%t", ether, vlan, proto, ports, caplen, got, want)
								}
							}
						}
					}
				}
			}
		})
	}
}

func stringName(p Predicate) string {
	var s string
	for _, c := range p.All {
		s += " AND " + c
	}
	for _, c := range p.Any {
		s += " OR " + c
	}
	return s
}

func TestLivePredicateUnprovedReadsRejected(t *testing.T) {
	p := Predicate{Any: []string{"ether[23]=1", "ether[80]=2"}}
	_, err := p.CompileLive(compileEthernet)
	require.ErrorIs(t, err, ErrLivePredicateUnsupported)
	require.ErrorIs(t, ValidateLivePredicate(&p, []layers.LinkType{layers.LinkTypeEthernet}, ""), ErrLivePredicateUnsupported)
	require.NoError(t, ValidateLivePredicate(&p, nil, ""))
}

func TestLivePredicateContextAndSyntaxRemainIndependent(t *testing.T) {
	links := []layers.LinkType{layers.LinkTypeEthernet}
	contextual := &Predicate{All: []string{"ip broadcast"}, Any: []string{"tcp", "udp"}}
	require.ErrorIs(t, ValidateLivePredicate(contextual, links, "lippycat-no-such-interface"), ErrContextRequired)
	contextual.Any[1] = "PRIVATE private-invalid ("
	err := ValidateLivePredicate(contextual, links, "lippycat-no-such-interface")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrContextRequired)
	require.NotContains(t, err.Error(), "PRIVATE")
}

func TestLivePredicateLongConditionalOffsetsAndFreshRegisters(t *testing.T) {
	const snaplen = 2048
	gate := []nativeInstruction{
		{Code: 0x30}, // ld byte [0]
		{Code: bpfJEQK, K: 2, Jf: 3},
		{Code: bpfLoadImm, K: 81}, {Code: bpfLoadXImm, K: 3}, {Code: bpfRetK, K: snaplen}, {Code: bpfRetK},
	}
	// Second clause checks the initial A and X, then performs a long sequence
	// of reads. The gate's rejection must jump beyond the 8-bit branch range.
	second := []nativeInstruction{
		{Code: bpfJEQK, K: 0, Jf: 2}, {Code: 0x87}, // TXA
		{Code: bpfJEQK, K: 0, Jt: 1}, {Code: bpfRetK},
	}
	for i := 0; i < 300; i++ {
		second = append(second, nativeInstruction{Code: 0x30, K: uint32(i)})
	}
	second = append(second, nativeInstruction{Code: bpfRetK, K: snaplen})
	joined, err := linkPredicates([][]nativeInstruction{gate, second}, nil)
	require.NoError(t, err)
	matcher, err := new(pcap.Handle).NewBPFInstructionFilter(joined)
	require.NoError(t, err)
	for _, caplen := range []int{0, 1, 299, 300, 301} {
		for _, first := range []byte{1, 2, 3} {
			data := make([]byte, 301)
			data[0] = first
			ci := gopacket.CaptureInfo{CaptureLength: caplen, Length: len(data)}
			require.Equal(t, first == 2 && caplen >= 300, matcher.Matches(ci, data[:caplen]))
		}
	}
}

func TestLiveCompilerRefusesUnprovedNativeControlFlowAndSnapshotLengths(t *testing.T) {
	allow := []nativeInstruction{{Code: bpfRetK, K: 64}}
	for _, program := range [][]nativeInstruction{
		{{Code: bpfJA, K: ^uint32(0)}, {Code: bpfRetK}},
		{{Code: bpfRetK, K: 65}},
		{{Code: 0x16}},                                        // RET A has no fixed snapshot length.
		{{Code: 0x20, K: 0xfffff038}, {Code: bpfRetK, K: 64}}, // Linux random metadata.
		{{Code: bpfJEQK, Jf: 2}, {Code: bpfRetK}},
		make([]nativeInstruction, pcap.MaxBpfInstructions+1),
	} {
		_, err := linkPredicates([][]nativeInstruction{allow, program}, nil)
		require.ErrorIs(t, err, ErrLivePredicateUnsupported)
	}
}
