//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func preparedCallPacket(t *testing.T, callID string, argument uint32, section uint32, iface uint32) *data.CapturedPacket {
	t.Helper()
	at := time.Unix(100, 7)
	raw := []byte(fmt.Sprintf("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: %s\r\nFrom: <sip:a@example.test>;tag=from\r\nTo: <sip:b@example.test>;tag=to\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", callID))
	packet := &data.CapturedPacket{Data: liTestSIPFrame(t, raw, false), LinkType: uint32(layers.LinkTypeEthernet), InterfaceName: "mirror", InterfaceIndex: iface,
		Metadata: &data.PacketMetadata{Protocol: "SIP", SrcIp: "192.0.2.1", DstIp: "192.0.2.2", Transport: "udp", SrcPort: 5060, DstPort: 5060,
			Sip: &data.SIPMetadata{CallId: callID, Method: "INVITE", CseqMethod: "INVITE", CseqNumber: 1, ViaBranch: "same-branch", FromTag: "from", ToTag: "to", FromUser: "12025550101", ToUser: "12025550102"}}}
	packet = withOfflineLICapture(t, packet, at, at, false, false)
	packet.OfflineProvenance.ArgumentIndex = argument
	packet.OfflineProvenance.Context.SectionId = section
	return packet
}

func preparedCallProcessor(t *testing.T) *Processor {
	t.Helper()
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir, cfg.FilePattern = true, t.TempDir(), "{callid}.pcap"
	p, err := newTestProcessor(t, Config{ProcessorID: "prepared-calls", ListenAddr: "127.0.0.1:0", PcapWriterConfig: cfg})
	require.NoError(t, err)
	return p
}

func TestPreparedCallCaptureIsolatesFilesAndJoinsOnlyItsChildren(t *testing.T) {
	p := preparedCallProcessor(t)
	packets := []*data.CapturedPacket{preparedCallPacket(t, "same", 0, 0, 0), preparedCallPacket(t, "same", 1, 0, 0), preparedCallPacket(t, "same", 1, 1, 0), preparedCallPacket(t, "same", 1, 1, 1)}
	batch := preparedEventBatch(t, packets...)
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	parent, identity := capture.scope, capture.identity
	require.NoError(t, capture.ProcessBatch(batch))
	require.Empty(t, batch.CallAnalysisOwner, "attempt lease must not escape the processing call")
	require.Len(t, p.callAggregator.GetCalls(), len(packets))
	require.Len(t, p.callCorrelator.GetCorrelatedCalls(), len(packets))
	var fileKeys, paths []string
	for _, envelope := range batch.Envelopes {
		child, err := fileCallScope(parent, envelope.Source.ObservationScope)
		require.NoError(t, err)
		key := scopedCallKey(child, "same")
		fileKeys = append(fileKeys, key)
		call, ok := p.callAggregator.GetCall(key)
		require.True(t, ok)
		require.Equal(t, 1, call.PacketCount)
		p.sessionOutputManager.writer.mu.RLock()
		writer := p.sessionOutputManager.writer.writers[key]
		require.NotNil(t, writer)
		paths = append(paths, writer.sipFilePath)
		p.sessionOutputManager.writer.mu.RUnlock()
	}
	// Live wire text can resemble an internal file key without taking ownership
	// of that file's call or lifecycle.
	forged := fileKeys[0]
	live := replayCallBatch(t, "live", "live-epoch", forged, false, time.Unix(100, 7))
	require.NoError(t, p.processBatchChecked(live))
	liveKey := scopedCallKey("live", forged)
	_, ok := p.callAggregator.GetCall(liveKey)
	require.True(t, ok)
	p.radiusMu.Lock()
	radiusKey := radiusFileOwnerKey(parent, identity.node, identity.session, identity.physical)
	require.NotNil(t, p.radiusCapture.LookupReplayOwner(radiusKey))
	p.radiusMu.Unlock()
	require.NoError(t, capture.Finish(context.Background()))
	require.NoError(t, capture.Finish(context.Background()))
	require.Equal(t, codes.FailedPrecondition, status.Code(p.SubscribeCorrelatedCalls(&data.SubscribeRequest{}, nil)), "retained private scopes cannot enter unprepared status transport")
	for _, key := range fileKeys {
		require.True(t, p.callLifecycle.IsFinalized(key))
	}
	require.False(t, p.callLifecycle.IsFinalized(liveKey))
	p.radiusMu.Lock()
	require.Nil(t, p.radiusCapture.LookupReplayOwner(radiusKey))
	p.radiusMu.Unlock()
	for i, path := range paths {
		file, err := os.Open(path)
		require.NoError(t, err)
		reader, err := pcapgo.NewReader(file)
		require.NoError(t, err)
		raw, info, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, packets[i].Data, raw)
		require.True(t, info.Timestamp.Equal(time.Unix(100, 7)))
		_, _, err = reader.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, file.Close())
	}
	require.Nil(t, capture.processor)
	require.Empty(t, capture.scope)
	_, err = p.beginPreparedCallCapture(preparedEventBatch(t, packets[0]))
	require.Error(t, err, "retiring a handle cannot reopen retained call generations")
	next := preparedCallPacket(t, "same", 0, 0, 0)
	next.OfflineProvenance.CaptureEpoch = "next-pass"
	_, err = p.beginPreparedCallCapture(preparedEventBatch(t, next))
	require.Error(t, err, "a prepared processor has one fixed capture owner until close")
	require.Error(t, p.processBatchChecked(replayCallBatch(t, "native", "another-pass", "same", true, time.Unix(100, 7))), "retirement cannot redirect native replay into the live namespace")
	require.Error(t, p.processBatchChecked(preparedEventBatch(t, packets[0])), "retirement cannot reopen unowned file consumers")
	stale := preparedEventBatch(t, packets[0])
	released := false
	stale.AfterProcess = []func(){func() { released = true }}
	require.Error(t, capture.ProcessBatch(stale))
	require.True(t, released)
}

func TestPreparedCallCaptureRejectsOverlapAndJoinsReentrantFinish(t *testing.T) {
	p := preparedCallProcessor(t)
	packet := preparedCallPacket(t, "same", 0, 0, 0)
	first := preparedEventBatch(t, packet)
	capture, err := p.beginPreparedCallCapture(first)
	require.NoError(t, err)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }); <-done })
	first.AfterProcess = []func(){func() { close(entered); <-release }}
	go func() { done <- capture.ProcessBatch(first) }()
	<-entered
	overlap := preparedEventBatch(t, packet)
	released := false
	overlap.AfterProcess = []func(){func() { released = true }}
	require.ErrorIs(t, capture.ProcessBatch(overlap), ErrCaptureScopeUnsettled)
	require.True(t, released)
	require.ErrorIs(t, capture.Finish(context.Background()), ErrCaptureScopeUnsettled)
	once.Do(func() { close(release) })
	err = <-done
	done <- err // Cleanup retains ownership of the terminal result.
	require.NoError(t, err)
	require.NoError(t, capture.Finish(context.Background()))

	p = preparedCallProcessor(t)
	batch := preparedEventBatch(t, packet)
	capture, err = p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	var callbackErr error
	batch.AfterProcess = []func(){func() { callbackErr = capture.Finish(context.Background()) }}
	require.NoError(t, capture.ProcessBatch(batch))
	require.ErrorIs(t, callbackErr, ErrCaptureScopeUnsettled)
	require.NoError(t, capture.Finish(context.Background()))
}

func TestPreparedCallCaptureRejectsForeignBatchWithoutSealingOwner(t *testing.T) {
	p := preparedCallProcessor(t)
	packet := preparedCallPacket(t, "same", 0, 0, 0)
	batch := preparedEventBatch(t, packet)
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	foreign := preparedCallPacket(t, "same", 0, 0, 0)
	foreign.OfflineProvenance.CaptureEpoch = "other-pass"
	refused := preparedEventBatch(t, foreign)
	released := false
	refused.AfterProcess = []func(){func() { released = true }}
	require.Error(t, capture.ProcessBatch(refused))
	require.True(t, released)
	require.Empty(t, p.callAggregator.GetCalls())
	require.NoError(t, capture.ProcessBatch(batch))
	require.NoError(t, capture.Finish(context.Background()))
}

func TestPreparedCallCaptureConstructorChecksFinishedEventRuntime(t *testing.T) {
	p, _ := preparedEventProcessor(t)
	packet := withOfflineLICapture(t, preparedDNSPacket(t, time.Unix(100, 0)), time.Unix(100, 0), time.Unix(100, 0), false, false)
	batch := preparedEventBatch(t, packet)
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	unowned := preparedEventBatch(t, packet)
	require.ErrorContains(t, p.processBatchChecked(unowned), "active prepared call capture")
	native := replayCallBatch(t, "native", "native-pass", "same", true, time.Unix(100, 0))
	require.ErrorContains(t, p.processBatchChecked(native), "active prepared call capture")
	foreign := withOfflineLICapture(t, preparedDNSPacket(t, time.Unix(101, 0)), time.Unix(101, 0), time.Unix(101, 0), false, false)
	foreign.OfflineProvenance.CaptureEpoch = "foreign"
	require.ErrorContains(t, p.processBatchChecked(preparedEventBatch(t, foreign)), "active prepared call capture")
	require.NoError(t, capture.ProcessBatch(batch))
	require.NoError(t, capture.Finish(context.Background()))
	packet.OfflineProvenance.CaptureEpoch = "next-pass"
	_, err = p.beginPreparedCallCapture(preparedEventBatch(t, packet))
	require.Error(t, err)
	require.Nil(t, p.preparedCalls)
}

func TestPreparedCallCaptureConstructorRejectsLIActivationBeforeMutation(t *testing.T) {
	p := preparedCallProcessor(t)
	batch := preparedEventBatch(t, preparedCallPacket(t, "same", 0, 0, 0))
	p.config.LIEnabled = true
	_, err := p.beginPreparedCallCapture(batch)
	require.ErrorContains(t, err, "joined LI delivery ownership")
	require.False(t, p.preparedCallScopes.Load())
	require.Nil(t, p.preparedCalls)
	p.config.LIEnabled = false
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err, "failed construction must not reserve the processor composition")
	require.NoError(t, capture.ProcessBatch(batch))
	require.NoError(t, capture.Finish(context.Background()))
}

func TestPreparedCallCaptureKeepsExactEffectiveCallAndPhysicalOutputTimes(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("known-progress=%t", known), func(t *testing.T) {
			p := preparedCallProcessor(t)
			physical := time.Unix(100, 7)
			effective := time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)
			packet := withOfflineLICapture(t, preparedCallPacket(t, "wide", 0, 0, 0), physical, effective, false, false)
			if !known {
				packet.OfflineProvenance.ObservationTime = nil
			}
			batch := preparedEventBatch(t, packet)
			capture, err := p.beginPreparedCallCapture(batch)
			require.NoError(t, err)
			parent := capture.scope
			require.NoError(t, capture.ProcessBatch(batch))
			child, err := fileCallScope(parent, batch.Envelopes[0].Source.ObservationScope)
			require.NoError(t, err)
			key := scopedCallKey(child, "wide")
			call, ok := p.callAggregator.GetCall(key)
			require.True(t, ok)
			require.True(t, call.StartTime.Equal(effective))
			p.callCorrelator.mu.RLock()
			require.Equal(t, known, p.callCorrelator.analysisClocks[parent].Known())
			p.callCorrelator.mu.RUnlock()
			p.sessionOutputManager.writer.mu.RLock()
			path := p.sessionOutputManager.writer.writers[key].sipFilePath
			p.sessionOutputManager.writer.mu.RUnlock()
			require.NoError(t, capture.Finish(context.Background()))
			file, err := os.Open(path)
			require.NoError(t, err)
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			raw, info, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.True(t, info.Timestamp.Equal(physical))
			require.Equal(t, packet.Data, raw)
			require.NoError(t, file.Close())
		})
	}
}

func TestPreparedCallCaptureShutdownAbandonsIncompletePass(t *testing.T) {
	p := preparedCallProcessor(t)
	batch := preparedEventBatch(t, preparedCallPacket(t, "same", 0, 0, 0))
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	require.NoError(t, capture.ProcessBatch(batch))
	require.NoError(t, p.Shutdown())
	require.ErrorIs(t, capture.Finish(context.Background()), ErrCallLifecycleShutdown)
	require.Nil(t, capture.processor)
	require.Empty(t, capture.scope)
	require.False(t, capture.finished)
}

func TestPreparedCallCaptureFinishJoinsDetachedFinalizer(t *testing.T) {
	p := preparedCallProcessor(t)
	batch := preparedEventBatch(t, preparedCallPacket(t, "same", 0, 0, 0))
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	require.NoError(t, capture.ProcessBatch(batch))
	parent := capture.scope
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	p.callLifecycle.Subscribe(func(event CallFinalizationEvent) {
		if scope, _, ok := splitScopedCallKey(event.CallID); ok && callScopeBelongsTo(scope, parent) {
			close(entered)
			<-release
		}
	})
	var finishErr error
	t.Cleanup(func() { once.Do(func() { close(release) }); <-done })
	go func() { defer close(done); finishErr = capture.Finish(context.Background()) }()
	<-entered
	require.ErrorIs(t, capture.Finish(context.Background()), ErrCaptureScopeUnsettled)
	capture.mu.Lock()
	attached, finished := capture.processor == p, capture.finished
	capture.mu.Unlock()
	require.True(t, attached)
	require.False(t, finished)
	once.Do(func() { close(release) })
	<-done
	require.NoError(t, finishErr)
	require.NoError(t, capture.Finish(context.Background()))
}

func TestPreparedCallCaptureShutdownJoinsAcceptedCallbacksBeforeConsumers(t *testing.T) {
	p := preparedCallProcessor(t)
	batch := preparedEventBatch(t, preparedCallPacket(t, "same", 0, 0, 0))
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	entered, release, done, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	var processErr, admissionErr, shutdownErr error
	batch.AfterProcess = []func(){func() {
		close(entered)
		<-release
		// Call consumers must remain open until this accepted callback joins.
		admission, err := p.callLifecycle.Admit("live-callback")
		admissionErr = err
		admission.Release()
	}}
	t.Cleanup(func() { once.Do(func() { close(release) }); <-done; <-stopped })
	go func() { defer close(done); processErr = capture.ProcessBatch(batch) }()
	<-entered
	p.sealPreparedCallAdmission()
	go func() { defer close(stopped); shutdownErr = p.Shutdown() }()
	require.Error(t, capture.ProcessBatch(preparedEventBatch(t, preparedCallPacket(t, "later", 0, 0, 0))))
	select {
	case <-stopped:
		t.Fatal("shutdown returned before an accepted callback joined")
	default:
	}
	once.Do(func() { close(release) })
	<-done
	<-stopped
	require.NoError(t, processErr)
	require.NoError(t, admissionErr)
	require.NoError(t, shutdownErr)
	require.ErrorIs(t, capture.Finish(context.Background()), ErrCallLifecycleShutdown)
}
