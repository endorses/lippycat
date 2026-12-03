package eventanalysis

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
)

type preparedReplayOwner struct{ node, session, epoch string }

func preparedOwner(info capture.PacketInfo) (preparedReplayOwner, error) {
	scope := info.ObservationScope
	owner := preparedReplayOwner{scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch()}
	if !scope.Available() || owner.node == "" || owner.session == "" || owner.epoch == "" {
		return preparedReplayOwner{}, fmt.Errorf("prepared file event requires known ingress and physical capture ownership")
	}
	return owner, nil
}

func validatePreparedPacket(info capture.PacketInfo) (preparedReplayOwner, error) {
	if !info.ObservationTimeKnown {
		return preparedReplayOwner{}, fmt.Errorf("prepared file event requires a known observation high-water")
	}
	if info.Packet == nil || info.Provenance == nil || infoDomain(Source{}, info) != clockdomain.Replay {
		return preparedReplayOwner{}, fmt.Errorf("prepared file event requires exact capture facts")
	}
	metadata := info.Packet.Metadata()
	if metadata == nil || !metadata.Timestamp.Equal(info.Provenance.EffectiveCapture.Timestamp) || metadata.Timestamp.After(info.ObservationTime) {
		return preparedReplayOwner{}, fmt.Errorf("prepared file event timestamp differs from supplied observation progress")
	}
	if fragments := info.PreparedUDPFragments; fragments != nil {
		if !info.Provenance.Derived || info.FragmentOriginals == nil || fragments.FiniteOriginals() != info.FragmentOriginals {
			return preparedReplayOwner{}, fmt.Errorf("prepared fragmented UDP observation differs from its verified file group")
		}
		for i := 0; i < info.FragmentOriginals.Len(); i++ {
			_, _, ci, _, known := info.FragmentOriginals.Record(i)
			if known && ci.Timestamp.After(info.ObservationTime) {
				return preparedReplayOwner{}, fmt.Errorf("UDP fragment exceeds prepared observation high-water")
			}
		}
	}
	return preparedOwner(info)
}

// PreparePackets checks a whole prepared file batch before output admission and
// binds this Runtime's single replay timeline. Files and interfaces in the same
// physical pass share it. No clock, protocol state, or counters advance here.
// The binding lasts until Close; native EOF and Reset cannot rotate it.
func (r *Runtime) PreparePackets(infos []capture.PacketInfo) error {
	return r.preparePackets(infos, true)
}

// CheckPreparedPackets validates the same complete batch and runtime ownership
// contract as PreparePackets without binding an owner or changing any state.
// Callers must still prepare at actual admission; a successful check is not a lease.
func (r *Runtime) CheckPreparedPackets(infos []capture.PacketInfo) error {
	return r.preparePackets(infos, false)
}

func (r *Runtime) preparePackets(infos []capture.PacketInfo, bind bool) error {
	var owner preparedReplayOwner
	for _, info := range infos {
		current, err := validatePreparedPacket(info)
		if err != nil {
			return err
		}
		if owner != (preparedReplayOwner{}) && owner != current {
			return fmt.Errorf("prepared file events have unrelated replay owners")
		}
		owner = current
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if owner == (preparedReplayOwner{}) {
		return nil
	}
	if bind {
		return r.admitPreparedReplay(owner)
	}
	return r.checkPreparedReplay(owner)
}

// admitPreparedReplay and admitNativeReplay require Runtime.mu. There is one
// fixed owner slot, rather than another independently growing retention map.
func (r *Runtime) admitPreparedReplay(owner preparedReplayOwner) error {
	if err := r.checkPreparedReplay(owner); err != nil {
		return err
	}
	r.preparedReplayOwner = owner
	return nil
}

func (r *Runtime) checkPreparedReplay(owner preparedReplayOwner) error {
	if r.preparedReplayFinished {
		return fmt.Errorf("prepared file capture is finished")
	}
	if r.nativeReplaySeen {
		return fmt.Errorf("prepared file event cannot share a native replay timeline")
	}
	if r.preparedReplayOwner != (preparedReplayOwner{}) && r.preparedReplayOwner != owner {
		return fmt.Errorf("prepared file event belongs to an unrelated replay owner")
	}
	return nil
}
func (r *Runtime) admitNativeReplay() error {
	if r.preparedReplayOwner != (preparedReplayOwner{}) {
		return fmt.Errorf("native replay cannot share a prepared file timeline")
	}
	r.nativeReplaySeen = true
	return nil
}

// ObservePreparedPacket consumes an explicitly prepared file observation. Until
// every bounded protocol owner separates record time from retention progress,
// absent progress is refused before state changes rather than inferred from an
// effective timestamp. Native and default packet APIs retain their behavior.
// The caller first validates the closed profile and its immutable byte owner.
func (r *Runtime) ObservePreparedPacket(source Source, info capture.PacketInfo) error {
	owner, err := validatePreparedPacket(info)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if err := r.admitPreparedReplay(owner); err != nil {
		return err
	}
	return r.observePacketLocked(source, info, true, info.PreparedUDPFragments)
}

// FinishPreparedCapture finalizes only the bound replay timeline at its captured
// end. The caller must first seal and join source admission. Matching repeated
// calls are idempotent; the owner remains bound and sealed until Runtime.Close.
// An unbound runtime is untouched, including any native replay observations.
func (r *Runtime) FinishPreparedCapture(scope observationscope.Scope) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.preparedReplayOwner == (preparedReplayOwner{}) {
		return nil
	}
	owner, err := preparedOwner(capture.PacketInfo{ObservationScope: scope})
	if err != nil {
		return err
	}
	if owner != r.preparedReplayOwner {
		return fmt.Errorf("prepared capture finish belongs to an unrelated replay owner")
	}
	if r.preparedReplayFinished {
		return nil
	}
	r.preparedReplayFinished = true
	restore := r.selectDomain(clockdomain.Replay)
	defer restore()
	r.eofSelectedDomain(true)
	return nil
}
