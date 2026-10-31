//go:build hunter || all

package email

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

type mailDiagnosticClock struct {
	now     time.Time
	created chan *processorMailTicker
}

func (c *mailDiagnosticClock) Now() time.Time { return c.now }
func (c *mailDiagnosticClock) NewTicker(time.Duration) pipeline.Ticker {
	ticker := &processorMailTicker{ch: make(chan time.Time, 1)}
	c.created <- ticker
	return ticker
}

// The writer checks locks at the actual logging boundary, rather than after
// cleanup has already returned and released them.
type mailDiagnosticWriter struct {
	mu        sync.Mutex
	data      bytes.Buffer
	processor *EmailPacketProcessor
	locked    bool
}

func (w *mailDiagnosticWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if bytes.Contains(data, []byte(`"msg":"SMTP buffer stats"`)) && w.processor != nil {
		if w.processor.ingress.TryLock() {
			w.processor.ingress.Unlock()
		} else {
			w.locked = true
		}
		if w.processor.store.mu.TryLock() {
			w.processor.store.mu.Unlock()
		} else {
			w.locked = true
		}
	}
	return w.data.Write(data)
}

type mailDiagnosticRecord struct {
	Message string              `json:"msg"`
	Phase   string              `json:"phase"`
	Stats   EmailTCPBufferStats `json:"buffer_stats"`
}

func (w *mailDiagnosticWriter) records(t *testing.T) ([]mailDiagnosticRecord, string, bool) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var records []mailDiagnosticRecord
	decoder := json.NewDecoder(bytes.NewReader(w.data.Bytes()))
	for decoder.More() {
		var record mailDiagnosticRecord
		require.NoError(t, decoder.Decode(&record))
		if record.Message == "SMTP buffer stats" {
			records = append(records, record)
		}
	}
	return records, w.data.String(), w.locked
}

func TestMailDiagnosticsPeriodicAndShutdownRetainDetachedAccounting(t *testing.T) {
	writer := &mailDiagnosticWriter{}
	logger.UseFile(writer)
	t.Cleanup(logger.Enable)
	clock := &mailDiagnosticClock{now: time.Unix(100, 0), created: make(chan *processorMailTicker, 2)}
	p, err := newEmailPacketProcessor(context.Background(), nil, nil, SMTPStreamFactoryConfig{}, clock)
	require.NoError(t, err)
	t.Cleanup(p.Close)
	writer.mu.Lock()
	writer.processor = p
	writer.mu.Unlock()
	// Both the reassembly and store cleanup routines must have installed their
	// tickers before the test delivers time. There are no real-time sleeps.
	var tickers []*processorMailTicker
	for range 2 {
		select {
		case ticker := <-clock.created:
			tickers = append(tickers, ticker)
		case <-time.After(time.Second):
			t.Fatal("mail cleanup ticker was not installed")
		}
	}
	scope, err := observationscope.New(observationscope.Facts{InterfaceName: "private-interface", InputFile: "/private/capture.pcap", CaptureEpoch: "private-epoch"})
	require.NoError(t, err)
	require.NoError(t, p.store.SetSelectionProvider(&selectionTestProvider{snapshot: func(capture.PacketInfo, int) (MailSelectionSnapshot, error) {
		return &mailGraphTestSnapshot{mask: 7, size: 16}, nil
	}}))
	session := p.store.Open(MailSessionKey{Scope: scope, Flow: "private-flow"}, clock.now)
	require.NotNil(t, session)
	require.True(t, p.store.Buffer(session, mailStorePacket("Subject: private-message"), clock.now))
	lease := p.store.Acquire(session, 0)
	require.NotNil(t, lease)
	t.Cleanup(lease.Release)
	p.store.Abort(session, "private-reason-content")
	p.store.End(session)
	graphSession := p.store.Open(MailSessionKey{Scope: scope, Flow: "private-graph-flow"}, clock.now)
	require.NotNil(t, graphSession)
	require.True(t, p.store.Buffer(graphSession, mailStorePacket("private-shared-message"), clock.now))
	require.NoError(t, p.store.enableGraph(graphSession))
	require.NoError(t, p.store.syncGraphOwnership(graphSession, func(capture.PacketInfo) (int, int64, int64, bool) {
		return 0, 0, 20, true
	}, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{
		{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction},
		{begin: 10, end: 20, transaction: 10, kind: smtpOwnershipTransaction},
	}, nil}}, true))
	expected := p.store.Stats()
	require.Equal(t, 2, expected.ActiveBuffers)
	require.Equal(t, 1, expected.InFlightPackets)
	require.EqualValues(t, 1, expected.AbortedSessions)
	require.Equal(t, 1, expected.PendingSharedOriginals)
	require.Equal(t, 2, expected.GraphUnresolvedOwners)
	require.Equal(t, 2, expected.GraphOwnerLinks)
	require.Positive(t, expected.RetainedSessionBytes)
	for _, ticker := range tickers {
		ticker.ch <- clock.now
	}
	require.Eventually(t, func() bool {
		records, _, _ := writer.records(t)
		return len(records) == 1
	}, time.Second, time.Millisecond)
	p.Close()
	p.Close()
	records, output, locked := writer.records(t)
	require.False(t, locked, "diagnostic I/O must not hold ingress or store locks")
	require.Len(t, records, 2)
	require.Equal(t, "periodic", records[0].Phase)
	require.Equal(t, "shutdown", records[1].Phase)
	require.Equal(t, expected, records[0].Stats)
	require.Equal(t, p.store.Stats(), records[1].Stats)
	require.Equal(t, 1, records[1].Stats.ActiveBuffers, "shutdown must expose detached ownership still live after cleanup")
	require.Equal(t, 1, records[1].Stats.InFlightPackets)
	require.Positive(t, records[1].Stats.RetainedSessionBytes)
	require.Less(t, records[1].Stats.RetainedBytes, expected.RetainedBytes)
	require.Zero(t, records[1].Stats.GraphOwners, "shutdown must sample after clearing the queued graph")
	require.Zero(t, records[1].Stats.PendingSharedOriginals)
	for _, secret := range []string{"private-interface", "/private/capture.pcap", "private-epoch", "private-flow", "private-message", "private-shared-message", "private-graph-flow", "private-reason-content"} {
		require.NotContains(t, output, secret)
	}
	lease.Release()
	require.Zero(t, p.store.Stats().RetainedBytes)
	p.logBufferStats("retired")
	records, _, _ = writer.records(t)
	require.Len(t, records, 3)
	require.Equal(t, "retired", records[2].Phase)
	require.Equal(t, p.store.Stats(), records[2].Stats)
	require.Zero(t, records[2].Stats.ActiveBuffers)
	require.EqualValues(t, 2, records[2].Stats.AbortedSessions, "terminal retirement must preserve cumulative losses")
	require.EqualValues(t, 1, records[2].Stats.AbortReasons.Other)
	require.EqualValues(t, 1, records[2].Stats.AbortReasons.StoreClosed)
}

func TestMailDiagnosticsDisabledSkipsSnapshot(t *testing.T) {
	logger.Disable()
	t.Cleanup(logger.Enable)
	// A nil store makes touching Stats fail. Suppressed diagnostics must return
	// before walking sessions or allocating a stats snapshot.
	p := &EmailPacketProcessor{}
	require.NotPanics(t, func() { p.logBufferStats("disabled") })
	logger.Enable() // The default INFO handler also excludes DEBUG snapshots.
	require.NotPanics(t, func() { p.logBufferStats("info") })
}

func TestMailDiagnosticsExposeLiveGraphGauges(t *testing.T) {
	writer := &mailDiagnosticWriter{}
	logger.UseFile(writer)
	t.Cleanup(logger.Enable)
	store, session := graphStoreForTest(t, MailBufferConfig{})
	require.True(t, store.Buffer(session, mailStorePacket("shared original"), time.Unix(10, 0)))
	require.NoError(t, store.enableGraph(session))
	require.NoError(t, store.syncGraphOwnership(session, func(capture.PacketInfo) (int, int64, int64, bool) {
		return 0, 0, 20, true
	}, &smtpOwnershipSnapshot{ranges: [2][]smtpOwnedRange{{
		{begin: 0, end: 10, transaction: 0, kind: smtpOwnershipTransaction},
		{begin: 10, end: 20, transaction: 10, kind: smtpOwnershipTransaction},
	}, nil}}, true))
	p := &EmailPacketProcessor{store: store}
	p.logBufferStats("pending")
	pending := store.Stats()
	require.Equal(t, 1, pending.PendingSharedOriginals)
	require.Equal(t, 2, pending.GraphUnresolvedOwners)
	require.NoError(t, store.resolveGraphOwner(session, 0, &types.EmailMetadata{Subject: "private-first"}, mailOwnerAccepted))
	require.NoError(t, store.resolveGraphOwner(session, 10, &types.EmailMetadata{Subject: "private-second"}, mailOwnerAccepted))
	lease, err := store.acquireGraphReady(session, true)
	require.NoError(t, err)
	require.NotNil(t, lease)
	t.Cleanup(lease.Release)
	p.logBufferStats("detached")
	detached := store.Stats()
	require.Equal(t, 1, detached.GraphLeases)
	require.Equal(t, 1, detached.GraphOriginals)
	require.Equal(t, 2, detached.GraphOwners)
	require.Equal(t, 2, detached.GraphOwnerLinks)
	require.Equal(t, 2, detached.GraphRanges)
	records, output, _ := writer.records(t)
	require.Len(t, records, 2)
	require.Equal(t, pending, records[0].Stats)
	require.Equal(t, detached, records[1].Stats)
	require.NotContains(t, output, "private-first")
	require.NotContains(t, output, "private-second")
}
