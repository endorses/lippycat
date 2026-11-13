package eventanalysis

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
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
	return preparedOwner(info)
}

// PreparePackets checks a whole prepared file batch before output admission and
// binds this Runtime's single replay timeline. Files and interfaces in the same
// physical pass share it. No clock, protocol state, or counters advance here.
// The binding lasts until Close; native EOF and Reset cannot rotate it.
func (r *Runtime) PreparePackets(infos []capture.PacketInfo) error {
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
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if owner == (preparedReplayOwner{}) {
		return nil
	}
	return r.admitPreparedReplay(owner)
}

// admitPreparedReplay and admitNativeReplay require Runtime.mu. There is one
// fixed owner slot, rather than another independently growing retention map.
func (r *Runtime) admitPreparedReplay(owner preparedReplayOwner) error {
	if r.nativeReplaySeen {
		return fmt.Errorf("prepared file event cannot share a native replay timeline")
	}
	if r.preparedReplayOwner != (preparedReplayOwner{}) && r.preparedReplayOwner != owner {
		return fmt.Errorf("prepared file event belongs to an unrelated replay owner")
	}
	r.preparedReplayOwner = owner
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
	if r.closed {
		return fmt.Errorf("event analysis runtime is closed")
	}
	if err := r.admitPreparedReplay(owner); err != nil {
		return err
	}
	return r.observePacketLocked(source, info, true)
}
