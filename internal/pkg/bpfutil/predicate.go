package bpfutil

import (
	"errors"
	"runtime"
	"slices"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Predicate intersects every All expression with the union of Any. An absent
// family imposes no restriction. Each string is an independently authored
// libpcap expression with its own decoding offsets.
type Predicate struct {
	All, Any []string
}

func (p *Predicate) Clone() *Predicate {
	if p == nil {
		return nil
	}
	return &Predicate{All: slices.Clone(p.All), Any: slices.Clone(p.Any)}
}

// Equal compares the actual clause boundaries as well as their contents.
func (p *Predicate) Equal(other *Predicate) bool {
	if p == nil || other == nil {
		return p == other
	}
	return slices.Equal(p.All, other.All) && slices.Equal(p.Any, other.Any)
}

// OfflinePredicate belongs to one serial reader and one native link type.
type OfflinePredicate struct {
	all, any []*pcap.BPF
}

func (p Predicate) CompileOffline(link layers.LinkType, snaplen int) (*OfflinePredicate, error) {
	compile := func(clauses []string) ([]*pcap.BPF, error) {
		programs := make([]*pcap.BPF, 0, len(clauses))
		for _, clause := range clauses {
			if strings.TrimSpace(clause) == "" || strings.IndexByte(clause, 0) >= 0 {
				return nil, errors.New("invalid empty or NUL capture predicate")
			}
			program, err := pcap.NewBPF(link, snaplen, clause)
			if err != nil {
				if compilerNeedsContext(err) {
					return nil, ErrContextRequired
				}
				if compilerNeedsLiveCapture(err) {
					return nil, ErrLiveCaptureRequired
				}
				return nil, errors.New("capture predicate is invalid for the input link type")
			}
			if runtime.GOOS == "linux" && hasSocketAncillaryLoads(program.Instructions()) {
				return nil, ErrLiveCaptureRequired
			}
			programs = append(programs, program)
		}
		return programs, nil
	}
	all, err := compile(p.All)
	if err != nil {
		return nil, err
	}
	anyOf, err := compile(p.Any)
	if err != nil {
		return nil, err
	}
	return &OfflinePredicate{all: all, any: anyOf}, nil
}

func (p *OfflinePredicate) Matches(ci gopacket.CaptureInfo, frame []byte) bool {
	for _, program := range p.all {
		if !program.Matches(ci, frame) {
			return false
		}
	}
	for _, program := range p.any {
		if program.Matches(ci, frame) {
			return true
		}
	}
	return len(p.any) == 0
}
