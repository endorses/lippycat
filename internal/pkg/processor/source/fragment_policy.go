package source

import (
	"errors"
	"math"
	"reflect"
	"sync"
)

// The reader samples these publishers without the source lifecycle lock. A
// replacement can hold that lock while it joins an old reader. Per-source tags
// distinguish reinstalls, including replacements with identical initial values.
type fragmentPolicy struct {
	mu         sync.Mutex
	read       [3]func() uint64
	observed   [3]uint64
	generation uint64
	active     bool
}

type fragmentPolicyPublisher interface {
	FragmentPolicyGeneration() uint64
}

// The caller owns LocalSource.mu. All production dynamic selection owners can
// identify their current publication. An opaque embedding cannot establish that
// one publication covered every member of a live physical record group.
func (s *LocalSource) bindLiveFragmentPolicyLocked() error {
	p := &s.fragmentPolicy
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active = false
	p.read = [3]func() uint64{}
	if s.IsFiniteReplay() || s.config.ProtocolMode != "voip" ||
		!s.retainFragmentOriginals.Load() && !s.config.RetainLiveTCPOriginals && !s.config.RetainLiveConnFragments {
		return nil
	}
	for i, owner := range []any{s.appFilter, s.remoteMediaResolver} {
		if owner == nil {
			continue
		}
		publisher, ok := owner.(fragmentPolicyPublisher)
		value := reflect.ValueOf(owner)
		if !ok || value.Kind() == reflect.Pointer && value.IsNil() {
			return errors.New("live original PCAP output requires an observable application and media policy generation")
		}
		p.read[i] = publisher.FragmentPolicyGeneration
	}
	if s.learnedRuntime != nil {
		p.read[2] = s.learnedRuntime.Store.PublicationSequence
	}
	if p.generation == math.MaxUint64 {
		return errors.New("live original PCAP policy generation exhausted")
	}
	p.generation++
	p.observed = p.sampleLocked()
	p.active = true
	return nil
}

func (p *fragmentPolicy) sampleLocked() (snapshot [3]uint64) {
	for i, read := range p.read {
		if read != nil {
			snapshot[i] = read()
		}
	}
	return snapshot
}

func (p *fragmentPolicy) current() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.active {
		return 0
	}
	snapshot := p.sampleLocked()
	if snapshot != p.observed {
		if p.generation == math.MaxUint64 {
			p.active = false
			return 0
		}
		p.observed = snapshot
		p.generation++
	}
	return p.generation
}

func (p *fragmentPolicy) allows(generation uint64) bool {
	return generation != 0 && generation == p.current()
}
