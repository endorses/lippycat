//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	pcaputil "github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var errSessionOutputClosed = errors.New("session output manager is closed")

type sessionCompletionMonitor interface {
	Start()
	Stop()
	SetVoIPPortCleaner(VoIPPortCleaner)
	ScheduleCloseReason(string, bool, CallFinalizationReason)
}

// OnCallStarted implements callregistry.LifecycleObserver. Writers are opened
// lazily by WritePacket, so a lifecycle start does not allocate output state.
func (m *SessionOutputManager) OnCallStarted(callregistry.Call) {}

// OnCallEnded schedules output closure without transferring registry state or
// writer ownership into the analyzer.
func (m *SessionOutputManager) OnCallEnded(call callregistry.Call, reason callregistry.EndReason) {
	m.scheduleCallEnd(call, reason, nil)
}

func (m *SessionOutputManager) scheduleCallEnd(call callregistry.Call, reason callregistry.EndReason, nativeLifetime *callregistry.Lifetime) {
	if m == nil {
		return
	}
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if !m.closed && m.monitor != nil && reason != callregistry.EndShutdown {
		expectRTP := call.State == "ACTIVE" || call.State == "ENDED"
		if monitor, ok := m.monitor.(*CallCompletionMonitor); ok {
			monitor.scheduleCloseReason(call.CallID, expectRTP, mapRegistryEndReason(reason), nativeLifetime)
		} else {
			m.monitor.ScheduleCloseReason(call.CallID, expectRTP, mapRegistryEndReason(reason))
		}
	}
}

var _ callregistry.LifecycleObserver = (*SessionOutputManager)(nil)

type sessionWriterCloser interface {
	Close() error
}

// SessionOutputManager owns all output resources whose lifetime is tied to a
// VoIP call. The call registry/aggregator owns call state; this manager merely
// observes that state and applies output policy (grace periods and PCAP close).
//
// Close excludes new writes before stopping lifecycle observation. It then
// closes the writers, ensuring callbacks cannot run before their files close.
type SessionOutputManager struct {
	writer    *PcapWriterManager
	lifecycle *CallLifecycleRegistry
	closer    sessionWriterCloser
	monitor   sessionCompletionMonitor

	lifecycleMu sync.RWMutex
	writesWG    sync.WaitGroup
	closed      bool
	startOnce   sync.Once
	closeOnce   sync.Once
	closeErr    error
}

func NewSessionOutputManager(
	writerConfig *PcapWriterConfig,
	monitorConfig *CallCompletionMonitorConfig,
	aggregator *voip.CallAggregator,
) (*SessionOutputManager, error) {
	monitorDefaults := monitorConfig
	if monitorDefaults == nil {
		monitorDefaults = DefaultCallCompletionMonitorConfig()
	}
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{TombstoneTTL: monitorDefaults.ClosedCallTTL})
	var writer *PcapWriterManager
	if writerConfig != nil && writerConfig.Enabled {
		var err error
		writer, err = NewPcapWriterManagerWithLifecycle(writerConfig, lifecycle)
		if err != nil {
			return nil, fmt.Errorf("create per-call PCAP writer manager: %w", err)
		}
	}

	return newSessionOutputManagerWithLifecycle(
		writer,
		NewCallCompletionMonitorWithLifecycle(monitorConfig, aggregator, writer, lifecycle),
		lifecycle,
	), nil
}

func newSessionOutputManager(writer *PcapWriterManager, monitor sessionCompletionMonitor) *SessionOutputManager {
	var lifecycle *CallLifecycleRegistry
	if writer != nil {
		lifecycle = writer.lifecycle
	}
	return newSessionOutputManagerWithLifecycle(writer, monitor, lifecycle)
}

func newSessionOutputManagerWithLifecycle(writer *PcapWriterManager, monitor sessionCompletionMonitor, lifecycle *CallLifecycleRegistry) *SessionOutputManager {
	manager := &SessionOutputManager{writer: writer, lifecycle: lifecycle, monitor: monitor}
	if writer != nil {
		manager.closer = writer
	}
	return manager
}

func (m *SessionOutputManager) Start() {
	if m == nil {
		return
	}
	m.startOnce.Do(func() {
		m.lifecycleMu.RLock()
		defer m.lifecycleMu.RUnlock()
		if !m.closed && m.monitor != nil {
			m.monitor.Start()
		}
	})
}

func (m *SessionOutputManager) SetVoIPPortCleaner(cleaner VoIPPortCleaner) {
	if m == nil {
		return
	}
	m.lifecycleMu.RLock()
	defer m.lifecycleMu.RUnlock()
	if !m.closed && m.monitor != nil {
		m.monitor.SetVoIPPortCleaner(cleaner)
	}
}

func (m *SessionOutputManager) Telemetry() PcapWriterTelemetry {
	if m == nil || m.writer == nil {
		return PcapWriterTelemetry{}
	}
	return m.writer.Telemetry()
}

// SetCallIDDisplay configures presentation before packet admission. Internal
// lifecycle, writer and completion keys always retain their scoped identity.
func (m *SessionOutputManager) SetCallIDDisplay(display func(string) string) error {
	if m == nil {
		return nil
	}
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	if m.closed {
		return errSessionOutputClosed
	}
	if m.writer == nil {
		return nil
	}
	m.writer.mu.Lock()
	defer m.writer.mu.Unlock()
	if m.writer.shutdown || len(m.writer.writers) != 0 {
		return errors.New("call identity display must be configured before writer admission")
	}
	config := *m.writer.config
	config.CallIDDisplay = display
	m.writer.config = &config
	return nil
}

// FinishCaptureScope finalizes a joined input pass without shutting down the
// run's output owners. The caller must prevent new admission in this scope.
// Other capture scopes remain writable and retain their completion policy.
func (m *SessionOutputManager) FinishCaptureScope(scope string) error {
	if m == nil {
		return nil
	}
	if !validCallScope(scope) {
		return errors.New("invalid capture call scope")
	}
	m.lifecycleMu.Lock()
	if m.closed {
		m.lifecycleMu.Unlock()
		return errSessionOutputClosed
	}
	monitor, writer := m.monitor, m.writer
	m.lifecycleMu.Unlock()
	var result error
	if finisher, ok := monitor.(interface{ FinishCaptureScope(string) error }); ok {
		result = finisher.FinishCaptureScope(scope)
	}
	if writer != nil {
		// Writers can exist without an aggregator observation. Consume one
		// matching key at a time rather than copying the run-wide writer map.
		for {
			var key string
			writer.mu.RLock()
			for candidate := range writer.writers {
				if got, _, ok := splitScopedCallKey(candidate); ok && callScopeBelongsTo(got, scope) {
					key = candidate
					break
				}
			}
			writer.mu.RUnlock()
			if key == "" {
				break
			}
			finalized, err := writer.FinalizeCall(key, CallFinalizationCaptureEnd)
			result = errors.Join(result, err)
			if !finalized.Finalized {
				// Never report a settled boundary while a parallel finalizer
				// still owns a writer. The monitor normally joins this work.
				return errors.Join(result, fmt.Errorf("capture scope %q writer %q is still finalizing", scope, key))
			}
		}
	}
	result = errors.Join(result, m.lifecycle.FinalizeCaptureScope(scope), writer.FinalizationError())
	return result
}

// Flush synchronizes current per-call output without finalizing calls. It uses
// the ordinary writer-operation barrier so Close joins every admitted flush.
func (m *SessionOutputManager) Flush(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.withPacketWriter(func(writer *PcapWriterManager) error { return writer.Flush(ctx) })
}

// WritePacket registers an in-flight operation before releasing the lifecycle
// lock. Close first rejects new writes, then waits for admitted writes before
// closing the writer, without holding a lock across external callbacks.
func (m *SessionOutputManager) WritePacket(
	callID, from, to string, timestamp time.Time, data []byte,
	linkType layers.LinkType, isRTP bool, metadata ...gopacket.CaptureInfo,
) error {
	return m.withPacketWriter(func(writer *PcapWriterManager) error {
		return writer.WritePacket(callID, from, to, timestamp, data, linkType, isRTP, metadata...)
	})
}

func (m *SessionOutputManager) writePacketWithAdmission(
	admission *CallAdmission, callID, from, to string, timestamp time.Time,
	data []byte, linkType layers.LinkType, isRTP bool, metadata ...gopacket.CaptureInfo,
) error {
	return m.withPacketWriter(func(writer *PcapWriterManager) error {
		return writer.writePacketWithAdmission(admission, callID, from, to, timestamp, data, linkType, isRTP, metadata...)
	})
}

// writeExactSessionPacket preserves explicit link availability behind the same
// lifecycle barrier as legacy writes. It never upgrades capture authority.
func (m *SessionOutputManager) writeExactSessionPacket(admission *CallAdmission, packet *data.CapturedPacket, ci gopacket.CaptureInfo) error {
	return m.withPacketWriter(func(writer *PcapWriterManager) error {
		meta := packet.Metadata.Sip
		if admission != nil {
			return writer.writePacketWithAdmissionExact(admission, meta.CallId, meta.FromUser, meta.ToUser, ci.Timestamp, packet.Data, layers.LinkType(packet.LinkType), packet.Metadata.Rtp != nil, true, ci)
		}
		return writer.writePacketGenerationExact(meta.CallId, meta.FromUser, meta.ToUser, ci.Timestamp, packet.Data, layers.LinkType(packet.LinkType), packet.Metadata.Rtp != nil, 0, true, ci)
	})
}

// Keep one call generation and one output-owner operation for the entire
// physical group. Packet metadata supplies call routing after analysis.
func (m *SessionOutputManager) writeSessionFragmentOriginals(admission *CallAdmission, packet *data.CapturedPacket, originals *packetview.FragmentOriginals) error {
	if err := pcaputil.ValidateFragmentOriginals(originals); err != nil {
		return err
	}
	return m.withPacketWriter(func(writer *PcapWriterManager) error {
		meta := packet.Metadata.Sip
		if admission == nil {
			owned, err := writer.lifecycle.Admit(meta.CallId)
			if err != nil {
				if finalized := new(FinalizedCallError); errors.As(err, &finalized) {
					writer.recordSuppressedLatePacket(meta.CallId, finalized.FinalizedAt)
				}
				return err
			}
			defer owned.Release()
			admission = owned
		}
		for i := 0; i < originals.Len(); i++ {
			data, link, ci, _, _ := originals.Record(i)
			if err := writer.writePacketWithAdmissionExact(admission, meta.CallId, meta.FromUser, meta.ToUser, ci.Timestamp, data, link, packet.Metadata.Rtp != nil, true, ci); err != nil {
				return fmt.Errorf("write physical call fragment %d: %w", i+1, err)
			}
		}
		return nil
	})
}

func (m *SessionOutputManager) withPacketWriter(write func(*PcapWriterManager) error) error {
	if m == nil {
		return nil
	}
	m.lifecycleMu.Lock()
	if m.closed {
		m.lifecycleMu.Unlock()
		return errSessionOutputClosed
	}
	writer := m.writer
	if writer != nil {
		m.writesWG.Add(1)
	}
	m.lifecycleMu.Unlock()
	if writer == nil {
		return nil
	}
	defer m.writesWG.Done()
	return write(writer)
}

// Close is safe for concurrent use and preserves shutdown ordering: stop the
// lifecycle monitor first, then close all output writers.
// Quiesce stops capture-side lifecycle work while leaving output and LI owners
// open. Persistent delivery drains its accepted backlog after this barrier.
func (m *SessionOutputManager) Quiesce() {
	if m == nil {
		return
	}
	m.lifecycleMu.Lock()
	m.closed = true
	monitor := m.monitor
	m.lifecycleMu.Unlock()
	if monitor != nil {
		monitor.Stop()
	}
	m.writesWG.Wait()
	if m.lifecycle != nil {
		m.lifecycle.ShutdownAndWait()
	}
}

func (m *SessionOutputManager) Close() error {
	if m == nil {
		return nil
	}
	m.closeOnce.Do(func() {
		m.Quiesce()
		m.lifecycleMu.Lock()
		closer := m.closer
		m.lifecycleMu.Unlock()

		// Stop and close outside the lifecycle lock. Writer shutdown invokes
		// externally supplied file-close callbacks, which may safely re-enter
		// this manager and observe the terminal state.
		if closer != nil {
			m.closeErr = closer.Close()
		}
	})
	return m.closeErr
}

func mapRegistryEndReason(reason callregistry.EndReason) CallFinalizationReason {
	switch reason {
	case callregistry.EndTimeout:
		return CallFinalizationIdleTimeout
	case callregistry.EndEvicted:
		return CallFinalizationCapacityEviction
	default:
		return CallFinalizationProtocolComplete
	}
}
