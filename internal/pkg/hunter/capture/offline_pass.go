//go:build hunter || all

package capture

import (
	"context"
	"errors"
	"fmt"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
)

// PrepareNextOfflinePass permits one explicit subsequent Start. The run owner
// must first settle selected output and supply the joined previous consumer's
// completion channel. Reader completion alone cannot retire its capture epoch.
// This operation neither starts input nor changes any authorization lifetime.
func (m *Manager) PrepareNextOfflinePass(ctx context.Context, previous *Completion, consumerJoined <-chan struct{}) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if err := m.checkAdmission(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := m.mainCtx.Err(); err != nil {
		return err
	}
	if !m.IsOffline() {
		return errors.New("next offline pass requires file input")
	}
	if previous == nil || previous.manager != m || previous.generation == nil {
		return errors.New("next offline pass requires this source owner's completion")
	}
	m.resultMu.Lock()
	current := m.activeGeneration == previous.generation
	m.resultMu.Unlock()
	if !current || m.offlineNextPrepared {
		return errors.New("offline pass boundary is stale or already prepared")
	}
	select {
	case <-previous.Done():
	default:
		return errors.New("offline source has not joined")
	}
	if err := previous.Wait(ctx); err != nil {
		return fmt.Errorf("previous offline source failed: %w", err)
	}
	select {
	case <-consumerJoined:
	default:
		return errors.New("offline consumer has not joined")
	}
	if m.packetBuffer == nil {
		return errors.New("previous offline packet buffer is unavailable")
	}
	snapshot := m.packetBuffer.Snapshot()
	if snapshot.TotalLength() != 0 || snapshot.InputPayloadBytes != 0 {
		return errors.New("previous offline packet buffer is not drained")
	}
	if err := m.validateOfflineConfig(); err != nil {
		return err
	}
	// Allocate before retiring the old owner so configuration/allocation failure
	// leaves its completion, epoch and buffer untouched.
	next, err := corecapture.NewPacketBufferWithConfig(m.mainCtx, corecapture.PacketBufferConfig{RegularCapacity: m.bufferSize, SIPCapacity: m.sipBufferSize, SIPPriority: m.sipPriority, InputPayloadBytes: m.capturePayloadBytes, ForwardingPayloadPool: m.forwardingPayloadPool})
	if err != nil {
		return fmt.Errorf("create next offline packet buffer: %w", err)
	}
	if err := errors.Join(ctx.Err(), m.mainCtx.Err()); err != nil {
		next.Close()
		return err
	}
	// This CAS admits the replacement while preserving the stopped owner's
	// identity if terminal shutdown won before this commit.
	if err := m.publishCaptureEpoch(nil); err != nil {
		next.Close()
		return err
	}
	m.packetBuffer.Close()
	if m.captureCancel != nil {
		m.captureCancel()
	}
	m.bufferMu.Lock()
	m.packetBuffer = next
	m.stopBuffer.Store(next)
	m.bufferMu.Unlock()
	if m.checkAdmission() != nil {
		next.FenceInputs()
	}
	m.offlineNextPrepared = true
	m.resultMu.Lock()
	m.finalObservation, m.finalObservationKnown = time.Time{}, false
	m.confirmedLinks = nil
	m.resultMu.Unlock()
	return nil
}
