//go:build processor || tap || all

package processor

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultCallCompletionMonitorConfig(t *testing.T) {
	config := DefaultCallCompletionMonitorConfig()

	assert.NotNil(t, config)
	assert.Equal(t, 5*time.Second, config.GracePeriod)
	assert.Equal(t, 1*time.Second, config.CheckInterval)
	assert.Equal(t, time.Hour, config.ClosedCallTTL)
	assert.Equal(t, 2*time.Minute, config.RetryWindow)
}

func TestMonitorRetainsMatched503UntilRetryAndClosesWithoutRetry(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{})
	monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{RetryWindow: 2 * time.Minute}, aggregator, nil, lifecycle)
	packet := func(method, cseqMethod string, code uint32, number uint64, branch string) *data.CapturedPacket {
		return &data.CapturedPacket{TimestampNs: time.Now().UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
			CallId: "synthetic-monitor", Method: method, CseqMethod: cseqMethod, ResponseCode: code,
			CseqNumber: number, ViaBranch: branch,
		}}}
	}
	require.True(t, monitor.ProcessPacket(packet("INVITE", "INVITE", 0, 1, "z9hG4bK-one"), "hunter-1"))
	require.True(t, monitor.ProcessPacket(packet("RESPONSE", "INVITE", 503, 1, "z9hG4bK-one"), "hunter-1"))
	monitor.checkEndedCalls()
	require.Zero(t, monitor.GetPendingCount())
	require.False(t, lifecycle.IsFinalized("synthetic-monitor"))

	require.True(t, monitor.ProcessPacket(packet("INVITE", "INVITE", 0, 2, "z9hG4bK-two"), "hunter-1"))
	monitor.checkEndedCalls()
	require.Zero(t, monitor.GetPendingCount())
	require.True(t, monitor.ProcessPacket(packet("RESPONSE", "INVITE", 200, 2, "z9hG4bK-two"), "hunter-1"))
	call, _ := aggregator.GetCall("synthetic-monitor")
	require.Equal(t, voip.CallStateActive, call.State)
	require.EqualValues(t, 1, aggregator.RetryTelemetry().RetriesSeen)
	require.EqualValues(t, 1, aggregator.RetryTelemetry().RecoveredCalls)

	// A separate failed call with an expired retry deadline closes without
	// borrowing the trailing-media grace period.
	expiredAggregator := voip.NewCallAggregator()
	expiredLifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{})
	expiredMonitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{RetryWindow: time.Nanosecond}, expiredAggregator, nil, expiredLifecycle)
	other := packet("INVITE", "INVITE", 0, 1, "z9hG4bK-other")
	other.Metadata.Sip.CallId = "synthetic-expired"
	expiredMonitor.ProcessPacket(other, "hunter-1")
	other = packet("RESPONSE", "INVITE", 503, 1, "z9hG4bK-other")
	other.Metadata.Sip.CallId = "synthetic-expired"
	expiredMonitor.ProcessPacket(other, "hunter-1")
	late := packet("INVITE", "INVITE", 0, 2, "z9hG4bK-late")
	late.Metadata.Sip.CallId = "synthetic-expired"
	require.False(t, expiredMonitor.ProcessPacket(late, "hunter-1"))
	expiredMonitor.checkEndedCalls()
	expiredMonitor.processPendingClose()
	require.True(t, expiredLifecycle.IsFinalized("synthetic-expired"))
	require.EqualValues(t, 1, expiredAggregator.RetryTelemetry().WindowExpiries)
}

func TestMonitorRestartRejectsOldTransactionAndMedia(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{})
	monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{RetryWindow: time.Nanosecond}, aggregator, nil, lifecycle)
	var finalizations atomic.Int32
	lifecycle.Subscribe(func(CallFinalizationEvent) { finalizations.Add(1) })
	packet := func(method string, code uint32, number uint64, branch string) *data.CapturedPacket {
		return &data.CapturedPacket{TimestampNs: time.Now().UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
			CallId: "synthetic-restart", Method: method, CseqMethod: "INVITE", ResponseCode: code,
			CseqNumber: number, ViaBranch: branch,
		}}}
	}
	oldInvite := packet("INVITE", 0, 1, "z9hG4bK-one")
	oldInvite.Metadata.Sip.FromTag = "old-from"
	require.True(t, monitor.ProcessPacket(oldInvite, "hunter"))
	oldMedia := packet("", 0, 0, "")
	oldMedia.Metadata.Rtp = &data.RTPMetadata{Ssrc: 100}
	require.True(t, monitor.ProcessPacket(oldMedia, "hunter"))
	oldFailure := packet("RESPONSE", 503, 1, "z9hG4bK-one")
	oldFailure.Metadata.Sip.FromTag = "old-from"
	require.True(t, monitor.ProcessPacket(oldFailure, "hunter"))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.True(t, lifecycle.IsFinalized("synthetic-restart"))
	require.EqualValues(t, 1, finalizations.Load())

	require.False(t, monitor.ProcessPacket(packet("RESPONSE", 200, 1, "z9hG4bK-one"), "hunter"))
	sameDialog := packet("INVITE", 0, 2, "z9hG4bK-same-dialog")
	sameDialog.Metadata.Sip.FromTag = "old-from"
	require.False(t, monitor.ProcessPacket(sameDialog, "hunter"))
	newInvite := packet("INVITE", 0, 2, "z9hG4bK-two")
	newInvite.Metadata.Sip.FromTag = "new-from"
	require.True(t, monitor.ProcessPacket(newInvite, "hunter"))
	require.False(t, lifecycle.IsFinalized("synthetic-restart"))
	require.False(t, monitor.ProcessPacket(packet("INVITE", 0, 1, "z9hG4bK-one"), "hunter"))
	require.False(t, monitor.ProcessPacket(packet("ACK", 0, 1, "z9hG4bK-old-ack"), "hunter"))
	require.False(t, monitor.ProcessPacket(oldMedia, "hunter"))
	answer := packet("RESPONSE", 200, 2, "z9hG4bK-two")
	answer.Metadata.Sip.FromTag = "new-from"
	answer.Metadata.Sip.ToTag = "new-to"
	answer.Metadata.Sip.MediaPorts = []uint32{18000}
	require.True(t, monitor.ProcessPacket(answer, "hunter"))
	oldAck := packet("ACK", 0, 2, "z9hG4bK-old-ack")
	oldAck.Metadata.Sip.FromTag = "old-from"
	oldAck.Metadata.Sip.ToTag = "old-to"
	require.False(t, monitor.ProcessPacket(oldAck, "hunter"))
	newAck := packet("ACK", 0, 2, "z9hG4bK-new-ack")
	newAck.Metadata.Sip.FromTag = "new-from"
	newAck.Metadata.Sip.ToTag = "new-to"
	require.True(t, monitor.ProcessPacket(newAck, "hunter"))
	oldBye := packet("BYE", 0, 3, "z9hG4bK-old-bye")
	oldBye.Metadata.Sip.CseqMethod = "BYE"
	oldBye.Metadata.Sip.FromTag = "old-from"
	oldBye.Metadata.Sip.ToTag = "old-to"
	require.False(t, monitor.ProcessPacket(oldBye, "hunter"))
	missingTagsBye := packet("BYE", 0, 4, "z9hG4bK-ambiguous-bye")
	missingTagsBye.Metadata.Sip.CseqMethod = "BYE"
	require.False(t, monitor.ProcessPacket(missingTagsBye, "hunter"))
	newMedia := packet("", 0, 0, "")
	newMedia.Metadata.Rtp = &data.RTPMetadata{Ssrc: 200}
	newMedia.Metadata.SrcPort = 9000
	require.False(t, monitor.ProcessPacket(newMedia, "hunter"))
	newMedia.Metadata.SrcPort = 18000
	require.True(t, monitor.ProcessPacket(newMedia, "hunter"))
	call, _ := aggregator.GetCall("synthetic-restart")
	require.Equal(t, voip.CallStateActive, call.State)
	require.Equal(t, 1, call.RTPStats.TotalPackets)
	newBye := packet("BYE", 0, 3, "z9hG4bK-new-bye")
	newBye.Metadata.Sip.CseqMethod = "BYE"
	newBye.Metadata.Sip.FromTag = "new-from"
	newBye.Metadata.Sip.ToTag = "new-to"
	require.True(t, monitor.ProcessPacket(newBye, "hunter"))
	call, _ = aggregator.GetCall("synthetic-restart")
	require.Equal(t, voip.CallStateEnding, call.State)
	require.EqualValues(t, 1, finalizations.Load())
	require.GreaterOrEqual(t, aggregator.RetryTelemetry().RejectedAttempts, uint64(1))
	require.GreaterOrEqual(t, aggregator.RetryTelemetry().RejectedMedia, uint64(2))
}

func TestMonitorCancellationContinuationKeepsItsOutputGeneration(t *testing.T) {
	tests := []struct {
		name        string
		wait        time.Duration
		continuable bool
	}{
		{name: "before deadline", wait: time.Second - time.Nanosecond, continuable: true},
		{name: "at deadline", wait: time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Unix(1000, 0)
			lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{})
			aggregator := voip.NewCallAggregator()
			monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{
				GracePeriod: time.Second, Now: func() time.Time { return now },
			}, aggregator, nil, lifecycle)
			const id = "synthetic-continuation"
			packet := func(method string, status uint32, cseq uint64, cseqMethod, branch, toTag string) *data.CapturedPacket {
				return &data.CapturedPacket{TimestampNs: now.UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
					CallId: id, Method: method, ResponseCode: status, CseqMethod: cseqMethod,
					CseqNumber: cseq, ViaBranch: branch, FromTag: "synthetic-from", ToTag: toTag,
				}}}
			}
			original, err := lifecycle.Admit(id)
			require.NoError(t, err)
			generation := original.Generation()
			original.Release()
			var finalized atomic.Int32
			lifecycle.Subscribe(func(CallFinalizationEvent) { finalized.Add(1) })

			require.True(t, monitor.ProcessPacket(packet("INVITE", 0, 1, "INVITE", "first", ""), "first-hop"))
			require.True(t, monitor.ProcessPacket(packet("CANCEL", 0, 1, "CANCEL", "first", ""), "first-hop"))
			require.True(t, monitor.ProcessPacket(packet("RESPONSE", 200, 1, "CANCEL", "first", "callee"), "second-hop"))
			monitor.checkEndedCalls()
			require.Zero(t, monitor.GetPendingCount())
			require.True(t, monitor.ProcessPacket(packet("RESPONSE", 487, 1, "INVITE", "first", "callee"), "first-hop"))
			ending, _ := aggregator.GetCall(id)
			require.Equal(t, voip.CallStateCancelled, ending.State)
			require.Equal(t, now.Add(time.Second), ending.RetryDeadline)
			now = now.Add(tt.wait)
			require.Equal(t, tt.continuable, monitor.ProcessPacket(packet("RESPONSE", 487, 1, "INVITE", "first", "callee"), "second-hop"))
			repeated, _ := aggregator.GetCall(id)
			require.Equal(t, ending.RetryDeadline, repeated.RetryDeadline)
			require.Equal(t, ending.AttemptVersion, repeated.AttemptVersion)
			require.Equal(t, tt.continuable, monitor.ProcessPacket(packet("INVITE", 0, 2, "INVITE", "next", ""), "second-hop"))
			monitor.checkEndedCalls()
			monitor.processPendingClose()
			if !tt.continuable {
				require.True(t, lifecycle.IsFinalized(id))
				require.EqualValues(t, 1, finalized.Load())
				return
			}
			require.Zero(t, finalized.Load())
			require.True(t, monitor.ProcessPacket(packet("RESPONSE", 200, 2, "INVITE", "next", "other-callee"), "second-hop"))
			current, err := lifecycle.Admit(id)
			require.NoError(t, err)
			require.Equal(t, generation, current.Generation())
			current.Release()
			active, _ := aggregator.GetCall(id)
			require.Greater(t, active.AttemptVersion, ending.AttemptVersion)
			require.Equal(t, voip.CallStateActive, active.State)
			require.Zero(t, active.RetryDeadline)
		})
	}
}

func TestMonitorExpiredTombstoneDoesNotRepeatCompletion(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{TombstoneTTL: time.Nanosecond})
	monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{RetryWindow: time.Nanosecond, ClosedCallTTL: time.Nanosecond}, aggregator, nil, lifecycle)
	var completed atomic.Int32
	lifecycle.Subscribe(func(CallFinalizationEvent) { completed.Add(1) })
	packet := func(method string, code uint32, number uint64, branch string) *data.CapturedPacket {
		return &data.CapturedPacket{TimestampNs: time.Now().UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
			CallId: "synthetic-expired-tombstone", Method: method, CseqMethod: "INVITE",
			CseqNumber: number, ViaBranch: branch, ResponseCode: code,
		}}}
	}
	require.True(t, monitor.ProcessPacket(packet("INVITE", 0, 1, "z9hG4bK-one"), "hunter"))
	require.True(t, monitor.ProcessPacket(packet("RESPONSE", 503, 1, "z9hG4bK-one"), "hunter"))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.EqualValues(t, 1, completed.Load())
	require.False(t, lifecycle.IsFinalized("synthetic-expired-tombstone"))
	monitor.checkEndedCalls()
	monitor.processPendingClose()
	require.Zero(t, monitor.GetPendingCount())
	require.EqualValues(t, 1, completed.Load())
	require.True(t, monitor.ProcessPacket(packet("INVITE", 0, 2, "z9hG4bK-two"), "hunter"))
	call, _ := aggregator.GetCall("synthetic-expired-tombstone")
	require.Equal(t, voip.CallStateTrying, call.State)
	require.EqualValues(t, 1, completed.Load())
}

func TestMonitorConcurrentRetryAndCompletionCheck(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{})
	monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{RetryWindow: 2 * time.Minute}, aggregator, nil, lifecycle)
	packet := func(method string, code uint32, number uint64, branch string) *data.CapturedPacket {
		return &data.CapturedPacket{TimestampNs: time.Now().UnixNano(), Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{
			CallId: "synthetic-race", Method: method, CseqMethod: "INVITE", ResponseCode: code,
			CseqNumber: number, ViaBranch: branch,
		}}}
	}
	monitor.ProcessPacket(packet("INVITE", 0, 1, "z9hG4bK-one"), "hunter")
	monitor.ProcessPacket(packet("RESPONSE", 503, 1, "z9hG4bK-one"), "hunter")
	var group sync.WaitGroup
	group.Add(2)
	go func() {
		defer group.Done()
		monitor.ProcessPacket(packet("INVITE", 0, 2, "z9hG4bK-two"), "hunter")
	}()
	go func() {
		defer group.Done()
		monitor.checkEndedCalls()
		monitor.processPendingClose()
	}()
	group.Wait()
	call, _ := aggregator.GetCall("synthetic-race")
	require.Equal(t, voip.CallStateTrying, call.State)
	require.False(t, lifecycle.IsFinalized("synthetic-race"))
}

func TestNewCallCompletionMonitor(t *testing.T) {
	tests := []struct {
		name                  string
		config                *CallCompletionMonitorConfig
		expectedGracePeriod   time.Duration
		expectedCheckInterval time.Duration
	}{
		{
			name:                  "nil config uses defaults",
			config:                nil,
			expectedGracePeriod:   5 * time.Second,
			expectedCheckInterval: 1 * time.Second,
		},
		{
			name: "custom config",
			config: &CallCompletionMonitorConfig{
				GracePeriod:   10 * time.Second,
				CheckInterval: 2 * time.Second,
			},
			expectedGracePeriod:   10 * time.Second,
			expectedCheckInterval: 2 * time.Second,
		},
		{
			name: "zero grace period gets default",
			config: &CallCompletionMonitorConfig{
				GracePeriod:   0,
				CheckInterval: 1 * time.Second,
			},
			expectedGracePeriod:   5 * time.Second,
			expectedCheckInterval: 1 * time.Second,
		},
		{
			name: "negative check interval gets default",
			config: &CallCompletionMonitorConfig{
				GracePeriod:   3 * time.Second,
				CheckInterval: -1,
			},
			expectedGracePeriod:   3 * time.Second,
			expectedCheckInterval: 1 * time.Second,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			monitor := NewCallCompletionMonitor(tt.config, nil, nil)

			assert.NotNil(t, monitor)
			assert.NotNil(t, monitor.config)
			assert.Equal(t, tt.expectedGracePeriod, monitor.config.GracePeriod)
			assert.Equal(t, tt.expectedCheckInterval, monitor.config.CheckInterval)
			assert.NotNil(t, monitor.pendingClose)
		})
	}
}

func TestCallCompletionMonitor_StartStop(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	config := &CallCompletionMonitorConfig{
		GracePeriod:   100 * time.Millisecond,
		CheckInterval: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)

	// Start monitor
	monitor.Start()

	// Should be running - wait a bit
	time.Sleep(100 * time.Millisecond)

	// Stop monitor
	monitor.Stop()

	// Should stop without hanging
}

func TestCallCompletionMonitor_StartWithNilComponents(t *testing.T) {
	// Should not panic with nil aggregator
	monitor1 := NewCallCompletionMonitor(nil, nil, nil)
	monitor1.Start()
	monitor1.Stop()

	// Should not panic with nil PCAP manager
	aggregator := voip.NewCallAggregator()
	monitor2 := NewCallCompletionMonitor(nil, aggregator, nil)
	monitor2.Start()
	monitor2.Stop()
}

type countingPortCleaner struct{ calls atomic.Int32 }

func (c *countingPortCleaner) CleanupCallPorts(string) { c.calls.Add(1) }

func TestCallCompletionMonitorFinalizesWithoutPCAP(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	lifecycle := NewCallLifecycleRegistry(CallLifecycleConfig{TombstoneTTL: time.Hour})
	monitor := NewCallCompletionMonitorWithLifecycle(&CallCompletionMonitorConfig{
		GracePeriod:    time.Nanosecond,
		CheckInterval:  time.Hour,
		RTPWaitTimeout: time.Nanosecond,
		ClosedCallTTL:  time.Hour,
	}, aggregator, nil, lifecycle)
	cleaner := &countingPortCleaner{}
	monitor.SetVoIPPortCleaner(cleaner)

	monitor.ScheduleCloseReason("no-pcap-call", false, CallFinalizationProtocolComplete)
	time.Sleep(time.Millisecond)
	monitor.processPendingClose()

	assert.True(t, lifecycle.IsFinalized("no-pcap-call"))
	assert.Equal(t, int32(1), cleaner.calls.Load())
	monitor.finalizeCall("no-pcap-call", CallFinalizationProtocolComplete)
	assert.Equal(t, int32(1), cleaner.calls.Load(), "cleanup must run once")
}

func TestCallCompletionMonitor_DetectsEndedCalls(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	// Use short intervals for testing
	// Short RTP wait timeout since we don't write RTP in this test
	config := &CallCompletionMonitorConfig{
		GracePeriod:    100 * time.Millisecond,
		CheckInterval:  50 * time.Millisecond,
		RTPWaitTimeout: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	// Simulate a call that starts and ends
	callID := "test-call-001"

	// Create PCAP writer for the call
	_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)

	// INVITE
	invitePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   callID,
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	// 200 OK
	okPacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:       callID,
				Method:       "",
				ResponseCode: 200,
			},
		},
	}
	aggregator.ProcessPacket(okPacket, "hunter-1")

	// BYE
	byePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: callID,
				Method: "BYE",
			},
		},
	}
	aggregator.ProcessPacket(byePacket, "hunter-1")

	// Check that call is now in pending state
	time.Sleep(60 * time.Millisecond) // Wait for check interval
	assert.Greater(t, monitor.GetPendingCount(), 0, "Call should be pending closure")

	// Wait for grace period to expire
	time.Sleep(150 * time.Millisecond)

	// Call should no longer be pending
	assert.Equal(t, 0, monitor.GetPendingCount(), "Call should have been closed after grace period")
}

func TestCallCompletionMonitor_GracePeriodRespected(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	// Track when CloseCallWriter is called
	var closeTime atomic.Int64
	var closeCalled atomic.Int32

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	// Use specific grace period
	// Short RTP wait timeout since we don't write RTP in this test
	gracePeriod := 200 * time.Millisecond
	config := &CallCompletionMonitorConfig{
		GracePeriod:    gracePeriod,
		CheckInterval:  50 * time.Millisecond,
		RTPWaitTimeout: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	// Simulate a call that ends
	callID := "test-call-002"

	// Create PCAP writer for the call
	_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)

	// Capture start time
	startTime := time.Now()

	// INVITE
	invitePacket := &data.CapturedPacket{
		TimestampNs: startTime.UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   callID,
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	// BYE
	byePacket := &data.CapturedPacket{
		TimestampNs: startTime.UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: callID,
				Method: "BYE",
			},
		},
	}
	aggregator.ProcessPacket(byePacket, "hunter-1")

	byeTime := time.Now()

	// Wait for the writer to be closed using Eventually to avoid race conditions
	// The close should happen after the grace period (200ms) plus some margin
	require.Eventually(t, func() bool {
		pcapManager.mu.RLock()
		_, exists := pcapManager.writers[callID]
		pcapManager.mu.RUnlock()

		if !exists {
			closeTime.Store(time.Now().UnixNano())
			closeCalled.Add(1)
			return true
		}
		return false
	}, gracePeriod+500*time.Millisecond, 10*time.Millisecond, "Close should have been called")

	// Verify grace period was respected
	closeNano := closeTime.Load()
	elapsed := time.Duration(closeNano - byeTime.UnixNano())
	// Allow some margin for timing
	assert.GreaterOrEqual(t, elapsed, gracePeriod-50*time.Millisecond,
		"Close should happen after grace period")
}

func TestCallCompletionMonitor_CancelPendingClose(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	// Long grace period but short RTP wait timeout since we don't write RTP
	config := &CallCompletionMonitorConfig{
		GracePeriod:    500 * time.Millisecond,
		CheckInterval:  50 * time.Millisecond,
		RTPWaitTimeout: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()

	// Simulate a call that ends
	callID := "test-call-003"

	// Create PCAP writer for the call
	_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)

	// INVITE
	invitePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   callID,
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	// BYE
	byePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: callID,
				Method: "BYE",
			},
		},
	}
	aggregator.ProcessPacket(byePacket, "hunter-1")

	// Wait for call to be scheduled for closure
	time.Sleep(100 * time.Millisecond)
	assert.Greater(t, monitor.GetPendingCount(), 0, "Call should be pending closure")

	// Stop the monitor to prevent race between CancelPendingClose and re-scheduling.
	// The monitor loop would otherwise immediately re-add the call since it's still ENDED.
	monitor.Stop()

	// Cancel the pending close
	monitor.CancelPendingClose(callID)

	// Verify pending count decreased
	assert.Equal(t, 0, monitor.GetPendingCount(), "Call should no longer be pending")
}

func TestCallCompletionMonitor_MultipleCalls(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	// Short RTP wait timeout since we don't write RTP in this test
	config := &CallCompletionMonitorConfig{
		GracePeriod:    100 * time.Millisecond,
		CheckInterval:  50 * time.Millisecond,
		RTPWaitTimeout: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	// Create multiple calls
	callIDs := []string{"call-1", "call-2", "call-3"}

	for _, callID := range callIDs {
		// Create PCAP writer for the call
		_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
		require.NoError(t, err)

		// INVITE
		invitePacket := &data.CapturedPacket{
			TimestampNs: time.Now().UnixNano(),
			Metadata: &data.PacketMetadata{
				Sip: &data.SIPMetadata{
					CallId:   callID,
					Method:   "INVITE",
					FromUser: "alice",
					ToUser:   "bob",
				},
			},
		}
		aggregator.ProcessPacket(invitePacket, "hunter-1")
	}

	// End all calls
	for _, callID := range callIDs {
		byePacket := &data.CapturedPacket{
			TimestampNs: time.Now().UnixNano(),
			Metadata: &data.PacketMetadata{
				Sip: &data.SIPMetadata{
					CallId: callID,
					Method: "BYE",
				},
			},
		}
		aggregator.ProcessPacket(byePacket, "hunter-1")
	}

	// Wait for calls to be scheduled
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 3, monitor.GetPendingCount(), "All 3 calls should be pending closure")

	// Wait for grace period
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, 0, monitor.GetPendingCount(), "All calls should have been closed")
}

func TestCallCompletionMonitor_ShutdownDiscardsPendingCompletion(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	// Very long grace period to ensure shutdown triggers closure, short RTP wait timeout
	config := &CallCompletionMonitorConfig{
		GracePeriod:    1 * time.Hour,
		CheckInterval:  50 * time.Millisecond,
		RTPWaitTimeout: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()

	// Create a call and end it
	callID := "test-call-shutdown"

	_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)

	invitePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   callID,
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	byePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: callID,
				Method: "BYE",
			},
		},
	}
	aggregator.ProcessPacket(byePacket, "hunter-1")

	// Wait for call to be scheduled
	time.Sleep(100 * time.Millisecond)
	assert.Greater(t, monitor.GetPendingCount(), 0, "Call should be pending closure")

	// Stopping the monitor discards scheduling. The manager owns shutdown flushes,
	// which must remain distinct from protocol completion.
	monitor.Stop()

	// The writer remains live until manager shutdown.
	pcapManager.mu.RLock()
	_, exists := pcapManager.writers[callID]
	pcapManager.mu.RUnlock()
	assert.True(t, exists, "monitor shutdown should not finalize a call")

	require.NoError(t, pcapManager.Close())
	pcapManager.mu.RLock()
	_, exists = pcapManager.writers[callID]
	pcapManager.mu.RUnlock()

	assert.False(t, exists, "manager shutdown should flush and remove the PCAP writer")
}

func TestCallCompletionMonitor_GetPendingCount_NilMonitor(t *testing.T) {
	var monitor *CallCompletionMonitor
	assert.Equal(t, 0, monitor.GetPendingCount())
}

func TestCallCompletionMonitor_CancelPendingClose_NilMonitor(t *testing.T) {
	var monitor *CallCompletionMonitor
	// Should not panic
	monitor.CancelPendingClose("test-call")
}

func TestCallCompletionMonitor_ConcurrentAccess(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	// Short RTP wait timeout since we don't write RTP in this test
	config := &CallCompletionMonitorConfig{
		GracePeriod:    50 * time.Millisecond,
		CheckInterval:  10 * time.Millisecond,
		RTPWaitTimeout: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	// Concurrent operations
	var wg sync.WaitGroup
	numGoroutines := 10

	for i := 0; i < numGoroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()

			callID := "concurrent-call-" + string(rune('0'+idx))

			// Create PCAP writer
			_, err := pcapManager.GetOrCreateWriter(callID, "alice", "bob")
			if err != nil {
				return
			}

			// Simulate call
			invitePacket := &data.CapturedPacket{
				TimestampNs: time.Now().UnixNano(),
				Metadata: &data.PacketMetadata{
					Sip: &data.SIPMetadata{
						CallId:   callID,
						Method:   "INVITE",
						FromUser: "alice",
						ToUser:   "bob",
					},
				},
			}
			aggregator.ProcessPacket(invitePacket, "hunter-1")

			// End call
			byePacket := &data.CapturedPacket{
				TimestampNs: time.Now().UnixNano(),
				Metadata: &data.PacketMetadata{
					Sip: &data.SIPMetadata{
						CallId: callID,
						Method: "BYE",
					},
				},
			}
			aggregator.ProcessPacket(byePacket, "hunter-1")

			// Random operations
			_ = monitor.GetPendingCount()
			if idx%2 == 0 {
				monitor.CancelPendingClose(callID)
			}
		}(i)
	}

	wg.Wait()

	// Wait for cleanup
	time.Sleep(100 * time.Millisecond)
}

func TestCallCompletionMonitor_FailedCallStateDetection(t *testing.T) {
	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	tmpDir := t.TempDir()

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tmpDir,
		FilePattern:  "{timestamp}_{callid}.pcap",
		SyncInterval: 5 * time.Second,
	}
	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	config := &CallCompletionMonitorConfig{
		GracePeriod:   100 * time.Millisecond,
		CheckInterval: 50 * time.Millisecond,
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	callID := "test-call-failed"

	// Create PCAP writer for the call
	_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)

	// INVITE
	invitePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   callID,
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	// The final INVITE response resolves the cancelled attempt.
	cancelPacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: callID,
				Method: "RESPONSE", CseqMethod: "INVITE", ResponseCode: 487,
			},
		},
	}
	aggregator.ProcessPacket(cancelPacket, "hunter-1")

	// Wait for call to be scheduled for closure
	time.Sleep(100 * time.Millisecond)
	assert.Greater(t, monitor.GetPendingCount(), 0, "Failed call should be pending closure")

	// Wait for grace period
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, 0, monitor.GetPendingCount(), "Failed call should have been closed")
}

// TestCallCompletionMonitor_WaitsForRTPBeforeClosing verifies that calls with RTP
// wait for RTP packets to be written to PCAP before firing voipcommand
func TestCallCompletionMonitor_WaitsForRTPBeforeClosing(t *testing.T) {
	tempDir := filepath.Join(os.TempDir(), "lippycat-rtp-wait-test")
	defer os.RemoveAll(tempDir)

	var voipCommandCalled bool
	var mu sync.Mutex

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tempDir,
		SyncInterval: 5 * time.Second,
		OnCallComplete: func(meta CallMetadata) {
			mu.Lock()
			voipCommandCalled = true
			mu.Unlock()
		},
	}

	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	config := &CallCompletionMonitorConfig{
		GracePeriod:    100 * time.Millisecond,
		CheckInterval:  50 * time.Millisecond,
		RTPWaitTimeout: 2 * time.Second, // Long enough for test
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	callID := "test-call-rtp-wait"

	// Create PCAP writer for the call
	writer, err := pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)
	require.NotNil(t, writer)

	// Simulate a call with RTP: INVITE -> 200 OK -> RTP -> BYE
	// INVITE
	invitePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:   callID,
				Method:   "INVITE",
				FromUser: "alice",
				ToUser:   "bob",
			},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	// 200 OK (call becomes ACTIVE)
	okPacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId:       callID,
				ResponseCode: 200,
			},
		},
	}
	aggregator.ProcessPacket(okPacket, "hunter-1")

	// RTP packet (tracked by aggregator, but NOT yet written to PCAP)
	rtpPacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{CallId: callID}, // For call association
			Rtp: &data.RTPMetadata{
				Ssrc:        12345,
				PayloadType: 0,
				Sequence:    1,
				Timestamp:   160,
			},
		},
	}
	aggregator.ProcessPacket(rtpPacket, "hunter-1")

	// Verify aggregator has RTP stats
	call, exists := aggregator.GetCall(callID)
	require.True(t, exists)
	require.NotNil(t, call.RTPStats)
	require.Greater(t, call.RTPStats.TotalPackets, 0, "Aggregator should have RTP stats")

	// BYE (call ends)
	byePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{
				CallId: callID,
				Method: "BYE",
			},
		},
	}
	aggregator.ProcessPacket(byePacket, "hunter-1")

	require.Eventually(t, func() bool {
		return monitor.GetPendingCount() > 0
	}, 500*time.Millisecond, 10*time.Millisecond, "call should become pending closure")

	// Call should still be pending (waiting for RTP in PCAP)
	mu.Lock()
	called := voipCommandCalled
	mu.Unlock()
	assert.False(t, called, "voipcommand should NOT have fired yet (waiting for RTP)")

	// Now write RTP to PCAP (simulates late-arriving RTP packets)
	dummyRTPData := make([]byte, 100)
	err = writer.WriteRTPPacket(time.Now(), dummyRTPData, 1) // LinkType 1 = Ethernet
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return voipCommandCalled
	}, 500*time.Millisecond, 10*time.Millisecond, "voipcommand should fire after RTP is written")

	// Now voipcommand should have fired
	mu.Lock()
	called = voipCommandCalled
	mu.Unlock()
	assert.True(t, called, "voipcommand should have fired after RTP was written")
	assert.Equal(t, 0, monitor.GetPendingCount(), "Call should have been closed")
}

// TestCallCompletionMonitor_RTPWaitTimeout verifies the timeout fallback
func TestCallCompletionMonitor_RTPWaitTimeout(t *testing.T) {
	tempDir := filepath.Join(os.TempDir(), "lippycat-rtp-timeout-test")
	defer os.RemoveAll(tempDir)

	var voipCommandCalled bool
	var mu sync.Mutex

	pcapConfig := &PcapWriterConfig{
		Enabled:      true,
		OutputDir:    tempDir,
		SyncInterval: 5 * time.Second,
		OnCallComplete: func(meta CallMetadata) {
			mu.Lock()
			voipCommandCalled = true
			mu.Unlock()
		},
	}

	pcapManager, err := NewPcapWriterManager(pcapConfig)
	require.NoError(t, err)

	aggregator := voip.NewCallAggregator()
	aggregator.SetBYETimewait(10 * time.Millisecond) // Short timewait for testing
	config := &CallCompletionMonitorConfig{
		GracePeriod:    50 * time.Millisecond,
		CheckInterval:  25 * time.Millisecond,
		RTPWaitTimeout: 150 * time.Millisecond, // Short timeout for test
	}

	monitor := NewCallCompletionMonitor(config, aggregator, pcapManager)
	monitor.Start()
	defer monitor.Stop()

	callID := "test-call-rtp-timeout"

	// Create PCAP writer
	_, err = pcapManager.GetOrCreateWriter(callID, "alice", "bob")
	require.NoError(t, err)

	// Simulate call with RTP in aggregator but NOT in PCAP
	invitePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{CallId: callID, Method: "INVITE", FromUser: "alice", ToUser: "bob"},
		},
	}
	aggregator.ProcessPacket(invitePacket, "hunter-1")

	okPacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{CallId: callID, ResponseCode: 200},
		},
	}
	aggregator.ProcessPacket(okPacket, "hunter-1")

	// RTP in aggregator only (not written to PCAP)
	rtpPacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{CallId: callID},
			Rtp: &data.RTPMetadata{Ssrc: 12345, PayloadType: 0, Sequence: 1, Timestamp: 160},
		},
	}
	aggregator.ProcessPacket(rtpPacket, "hunter-1")

	// BYE
	byePacket := &data.CapturedPacket{
		TimestampNs: time.Now().UnixNano(),
		Metadata: &data.PacketMetadata{
			Sip: &data.SIPMetadata{CallId: callID, Method: "BYE"},
		},
	}
	aggregator.ProcessPacket(byePacket, "hunter-1")

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return voipCommandCalled
	}, 500*time.Millisecond, 10*time.Millisecond, "voipcommand should fire after RTP wait timeout")

	// voipcommand should have fired due to timeout
	mu.Lock()
	called := voipCommandCalled
	mu.Unlock()
	assert.True(t, called, "voipcommand should have fired after RTP wait timeout")
	assert.Equal(t, 0, monitor.GetPendingCount(), "Call should have been closed after timeout")
}
