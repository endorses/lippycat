package eventanalysis

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/dhcp"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/inventory"
	"github.com/endorses/lippycat/internal/pkg/ntp"
)

// A session key is supplied by the local authenticated ingress owner, never by
// packet sidecars. Physical passes within it have independent clocks. All clocks
// retain the same Runtime trackers, capacities, assembler and byte ledgers.
type preparedSession struct {
	timelines map[[32]byte]*preparedTimeline
	reserved  uint64
}

type preparedTimeline struct {
	domain   clockdomain.Domain
	reserved uint64
}

func physicalReplayKey(owner preparedReplayOwner) [32]byte {
	h := sha256.New()
	for _, value := range []string{owner.node, owner.session, owner.epoch} {
		var length [8]byte
		binary.LittleEndian.PutUint64(length[:], uint64(len(value)))
		h.Write(length[:])
		h.Write([]byte(value))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func preparedSessionBytes() uint64 {
	return uint64(unsafe.Sizeof(preparedSession{}) + 32 + unsafe.Sizeof((*preparedSession)(nil)))
}

func preparedTimelineBytes() uint64 {
	// The logical descriptor model excludes allocator/map spare capacity, as
	// existing tracker entry costs do. DNS heaps remain charged per query entry.
	return uint64(unsafe.Sizeof(preparedTimeline{})+32+unsafe.Sizeof((*preparedTimeline)(nil))+unsafe.Sizeof(runtimeClock{})+2*unsafe.Sizeof(clockdomain.Domain(0))+unsafe.Sizeof(uint64(0))) +
		dns.ReplayClockRetentionBytes() + dhcp.ReplayClockRetentionBytes() + ntp.ReplayClockRetentionBytes() + inventory.ReplayClockRetentionBytes()
}

func (r *Runtime) sessionBudget() *analysisRetentionBudget {
	if r.reassemblyRetention != nil {
		return r.reassemblyRetention
	}
	return r.framingRetention()
}

func (r *Runtime) preparedSessionDomain(owner string, physical preparedReplayOwner, bind bool) (clockdomain.Domain, error) {
	if owner == "" {
		return 0, fmt.Errorf("prepared replay requires a local session owner")
	}
	sessionKey := sha256.Sum256([]byte(owner))
	physicalKey := physicalReplayKey(physical)
	session := r.preparedSessions[sessionKey]
	if session != nil {
		if timeline := session.timelines[physicalKey]; timeline != nil {
			return timeline.domain, nil
		}
	}
	if !bind {
		return 0, nil
	}
	budget := r.sessionBudget()
	if budget == nil {
		return 0, fmt.Errorf("prepared session clocks require bounded analysis metadata")
	}
	cost := preparedTimelineBytes()
	if session == nil {
		cost += preparedSessionBytes()
	}
	if !budget.reserve(cost, "metadata") {
		return 0, fmt.Errorf("prepared session clock metadata limit exhausted")
	}
	if r.preparedSessions == nil {
		r.preparedSessions = make(map[[32]byte]*preparedSession)
	}
	if session == nil {
		session = &preparedSession{timelines: make(map[[32]byte]*preparedTimeline), reserved: preparedSessionBytes()}
		r.preparedSessions[sessionKey] = session
	}
	domain := clockdomain.NewReplay()
	session.timelines[physicalKey] = &preparedTimeline{domain: domain, reserved: preparedTimelineBytes()}
	return domain, nil
}

// CheckPreparedPacketsForOwner validates without acquiring clocks or state.
func (r *Runtime) CheckPreparedPacketsForOwner(owner string, infos []capture.PacketInfo) error {
	return r.preparePacketsForOwner(owner, infos, false)
}

// PreparePacketsForOwner admits a checked batch under a local ingress owner.
// Files/interfaces in one physical pass share a clock; independent passes do not.
func (r *Runtime) PreparePacketsForOwner(owner string, infos []capture.PacketInfo) error {
	return r.preparePacketsForOwner(owner, infos, true)
}

func (r *Runtime) preparePacketsForOwner(owner string, infos []capture.PacketInfo, bind bool) error {
	if owner == "" {
		return fmt.Errorf("prepared replay requires a local session owner")
	}
	for _, info := range infos {
		if _, err := validatePreparedPacket(info); err != nil {
			return err
		}
		if err := validatePreparedPath(Source{}, info); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	// Admission is rolled back if a later clock cannot reserve its descriptors.
	// Existing clocks are never retired by a failed batch preparation.
	key := sha256.Sum256([]byte(owner))
	prior := make(map[[32]byte]bool)
	if session := r.preparedSessions[key]; session != nil {
		for k := range session.timelines {
			prior[k] = true
		}
	}
	for _, info := range infos {
		physical, _ := preparedOwner(info)
		if _, err := r.preparedSessionDomain(owner, physical, bind); err != nil {
			if session := r.preparedSessions[key]; session != nil {
				for k, timeline := range session.timelines {
					if !prior[k] {
						r.sessionBudget().release(timeline.reserved)
						delete(session.timelines, k)
					}
				}
				if len(session.timelines) == 0 {
					r.sessionBudget().release(session.reserved)
					delete(r.preparedSessions, key)
				}
			}
			return err
		}
	}
	return nil
}

func validatePreparedPath(source Source, info capture.PacketInfo) error {
	if !source.ObservationScope.Available() {
		source.ObservationScope = info.ObservationScope
	}
	checked, err := sourceWithCheckedEncapsulation(source, info.NativeEncapsulationScope, info.Packet, info.LinkType, info.OriginalRecord(), info.Provenance != nil && info.Provenance.Derived)
	if err != nil {
		return err
	}
	_, err = sourceReassemblyKey(checked)
	return err
}

// ObservePreparedPacketForOwner atomically validates, admits its clock, and
// observes one packet. It never advances a sibling replay or the live clock.
func (r *Runtime) ObservePreparedPacketForOwner(owner string, source Source, info capture.PacketInfo) error {
	physical, err := validatePreparedPacket(info)
	if err != nil {
		return err
	}
	if err := validatePreparedPath(source, info); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	domain, err := r.preparedSessionDomain(owner, physical, true)
	if err != nil {
		return err
	}
	return r.observePacketLocked(source, info, true, info.PreparedUDPFragments, domain)
}

// FinishPreparedCaptureForOwner requires the caller to seal and join admission.
// Repeated finish is a no-op. It releases clock descriptors for bounded reuse;
// a later explicit admission receives a fresh token, never an old scope identity.
func (r *Runtime) FinishPreparedCaptureForOwner(owner string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	r.finishPreparedSessionLocked(sha256.Sum256([]byte(owner)))
	return nil
}

func (r *Runtime) finishPreparedSessionLocked(key [32]byte) {
	session := r.preparedSessions[key]
	if session == nil {
		return
	}
	timelines := make([]*preparedTimeline, 0, len(session.timelines))
	for _, timeline := range session.timelines {
		timelines = append(timelines, timeline)
	}
	sort.Slice(timelines, func(i, j int) bool { return timelines[i].domain < timelines[j].domain })
	for _, timeline := range timelines {
		restore := r.selectDomain(timeline.domain)
		r.eofSelectedDomain(true)
		restore()
		delete(r.clocks, timeline.domain)
		delete(r.domainGeneration, timeline.domain)
		r.sessionBudget().release(timeline.reserved)
	}
	r.sessionBudget().release(session.reserved)
	delete(r.preparedSessions, key)
	return
}
