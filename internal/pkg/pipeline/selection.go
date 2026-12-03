package pipeline

import (
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

// RemoteSignallingSelection freezes the original dialog selection without
// retaining parser headers, a packet callback, or a new server authorization.
type RemoteSignallingSelection struct {
	CallID, FromTag, ToTag, Method, CSeqMethod                                       string
	CSeqNumber                                                                       uint64
	Session, Generation, SelectionRevision, CapturePolicyRevision, ControlGeneration uint64
	ProcessorID                                                                      string
	ProofDigest                                                                      [32]byte
	RuleLifetime                                                                     [32]byte
	InheritedFilterIDs                                                               []string
}

// SelectionTokenSet records alternatives from one original selection. Tokens
// identify uninterrupted, process-local predicate lifetimes, not server grants.
type SelectionTokenSet map[string][32]byte

// MultipartSelection is local custody evidence for a keyword-selected SMS
// group. Cloning a selection only borrows it. Packet and overflow owners each
// retain one reference until they pass or dispose of the corresponding output.
type MultipartSelection interface {
	Current() bool
	Retain() bool
	Release()
}

// LocalSelectionProof retains selection after reservation callbacks have been
// released. Direct alternatives select independently; every Owners entry must
// have a surviving alternative for inherited selection. It is never transported.
type LocalSelectionProof struct {
	MultipartSMS MultipartSelection `json:"-" yaml:"-"`
	// SourcePolicy is a captured lifetime for an explicit immutable local
	// source policy, distinct from ordinary application predicates.
	SourcePolicy     [32]byte
	RemoteSignalling *RemoteSignallingSelection
	// RemoteMedia records the local lifetime of an ordinary resolved media rule.
	RemoteMedia [32]byte
	// LearnedBindings binds the ordinary reference candidates to their
	// uninterrupted lifetimes in the producer's learned store.
	LearnedBindings [32]byte
	// LearnedMediaProof pins the protected shape of a mixed local candidate set.
	LearnedMediaProof bool
	Direct            SelectionTokenSet
	Owners            []SelectionTokenSet
	// RADIUS entries correspond positionally to original grouped attribution
	// references. Their lifetimes select independently without generic IDs.
	RADIUSDirect    []SelectionTokenSet
	RADIUSInherited []SelectionTokenSet
}

func (p *LocalSelectionProof) Clone() *LocalSelectionProof {
	return p.clone(false)
}

// CloneOwnedIDs detaches map key text for a long-lived owner that reserves the
// visible ID lengths and cannot retain longer substrings from the producer.
func (p *LocalSelectionProof) CloneOwnedIDs() *LocalSelectionProof {
	return p.clone(true)
}

func (p *LocalSelectionProof) clone(detachIDs bool) *LocalSelectionProof {
	if p == nil {
		return nil
	}
	cloneSet := func(s SelectionTokenSet) SelectionTokenSet {
		if s == nil {
			return nil
		}
		out := make(SelectionTokenSet, len(s))
		for k, v := range s {
			if detachIDs {
				k = strings.Clone(k)
			}
			out[k] = v
		}
		return out
	}
	out := &LocalSelectionProof{
		MultipartSMS:      p.MultipartSMS,
		SourcePolicy:      p.SourcePolicy,
		RemoteMedia:       p.RemoteMedia,
		LearnedBindings:   p.LearnedBindings,
		LearnedMediaProof: p.LearnedMediaProof,
		Direct:            cloneSet(p.Direct),
	}
	if p.RemoteSignalling != nil {
		r := *p.RemoteSignalling
		r.CallID, r.FromTag, r.ToTag = strings.Clone(r.CallID), strings.Clone(r.FromTag), strings.Clone(r.ToTag)
		r.Method, r.CSeqMethod, r.ProcessorID = strings.Clone(r.Method), strings.Clone(r.CSeqMethod), strings.Clone(r.ProcessorID)
		r.InheritedFilterIDs = make([]string, len(p.RemoteSignalling.InheritedFilterIDs))
		for i, id := range p.RemoteSignalling.InheritedFilterIDs {
			r.InheritedFilterIDs[i] = strings.Clone(id)
		}
		out.RemoteSignalling = &r
	}
	if p.Owners != nil {
		out.Owners = make([]SelectionTokenSet, len(p.Owners))
		for i, s := range p.Owners {
			out.Owners[i] = cloneSet(s)
		}
	}
	for _, s := range p.RADIUSDirect {
		out.RADIUSDirect = append(out.RADIUSDirect, cloneSet(s))
	}
	for _, s := range p.RADIUSInherited {
		out.RADIUSInherited = append(out.RADIUSInherited, cloneSet(s))
	}
	return out
}

// RetainedBytes charges detached proof descriptors, logical map headers and entries,
// and their ID text. Multipart groups already have their own bounded owner.
func (p *LocalSelectionProof) RetainedBytes() uint64 {
	if p == nil {
		return 0
	}
	total := uint64(unsafe.Sizeof(*p))
	setBytes := func(set SelectionTokenSet) {
		if set == nil {
			return
		}
		total, _ = counterutil.Sum(total, uint64(unsafe.Sizeof(set)))
		for id, token := range set {
			total, _ = counterutil.Sum(total, uint64(unsafe.Sizeof(id)+unsafe.Sizeof(token)))
			total, _ = counterutil.Sum(total, uint64(len(id)))
		}
	}
	setBytes(p.Direct)
	for _, sets := range [][]SelectionTokenSet{p.Owners, p.RADIUSDirect, p.RADIUSInherited} {
		for _, set := range sets {
			total, _ = counterutil.Sum(total, uint64(unsafe.Sizeof(set)))
			setBytes(set)
		}
	}
	if remote := p.RemoteSignalling; remote != nil {
		total, _ = counterutil.Sum(total, uint64(unsafe.Sizeof(*remote)))
		for _, text := range []string{remote.CallID, remote.FromTag, remote.ToTag, remote.Method, remote.CSeqMethod, remote.ProcessorID} {
			total, _ = counterutil.Sum(total, uint64(len(text)))
		}
		for _, id := range remote.InheritedFilterIDs {
			total, _ = counterutil.Sum(total, uint64(unsafe.Sizeof(id)))
			total, _ = counterutil.Sum(total, uint64(len(id)))
		}
	}
	return total
}
