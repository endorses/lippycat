package eventanalysis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	tlsparser "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/stretchr/testify/require"
)

func tlsRetentionOffer(s *applicationStream, frame []byte, mark reassemblyMark) {
	smtpRetentionLine(s, string(frame), 1001)
	mark.end = len(frame)
	s.marks = []reassemblyMark{mark}
}

func TestTLSRetentionReplacementPreflightsBuffersAndMetadata(t *testing.T) {
	frame := pendingTLSRecord([]byte{1, 0, 0, 100, 0, 0, 0, 0})
	mark := smtpRetentionMark("first", time.Unix(1, 0))
	s := smtpRetentionStream(1 << 20)
	tlsRetentionOffer(s, frame, mark)
	require.True(t, s.prepareTLSStorage(len(frame), mark))
	b := s.tlsRetentionBudget()
	before := b.snapshot().Used
	s.tlsHandshake = append(s.tlsHandshake, frame[5:]...)
	s.tlsHeaders = append(s.tlsHeaders, frame[:5]...)
	s.tlsHeaderPayloadEnds = append(s.tlsHeaderPayloadEnds, len(frame)-5)
	s.mergeTLSContext(mark)
	prior := &s.tlsHandshake[0]
	b.stats.Limit = before + 15 // replacement payload alone needs 16 bytes
	require.False(t, s.prepareTLSStorage(len(frame), mark))
	require.True(t, prior == &s.tlsHandshake[0])
	require.Equal(t, before, b.snapshot().Used)
	require.Positive(t, b.snapshot().BufferRejected)
	b.stats.Limit = before + 26 // admits payload/header replacements, refuses larger context
	larger := smtpRetentionMark(strings.Repeat("x", 32), time.Unix(1, 0))
	require.False(t, s.prepareTLSStorage(len(frame), larger))
	require.True(t, prior == &s.tlsHandshake[0])
	require.Equal(t, before, b.snapshot().Used)
	require.Positive(t, b.snapshot().MetadataRejected)
	b.stats.Limit = 1 << 20
	require.True(t, s.prepareTLSStorage(len(frame), mark))
	require.False(t, prior == &s.tlsHandshake[0])
	require.Greater(t, b.snapshot().Peak, before)
	s.releaseTLSStorage()
	require.Zero(t, b.snapshot().Used)
	require.Equal(t, reassemblyMark{}, s.tlsContext)
	s.releaseTLSStorage()
	require.Zero(t, b.snapshot().Used)
}

func TestTLSRetentionPrefixConsumptionKeepsOriginalBackingClaim(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	hello := testClientHello()[5:]
	frame := pendingTLSRecord(append(append([]byte(nil), hello...), hello[:8]...))
	mark := smtpRetentionMark("source", time.Unix(2, 0))
	tlsRetentionOffer(s, frame, mark)
	require.True(t, s.prepareTLSStorage(len(frame), mark))
	s.tlsHandshake = append(s.tlsHandshake, frame[5:]...)
	s.tlsHeaders = append(s.tlsHeaders, frame[:5]...)
	s.tlsHeaderPayloadEnds = append(s.tlsHeaderPayloadEnds, len(frame)-5)
	s.mergeTLSContext(mark)
	before := s.tlsRetentionBudget().snapshot().Used
	payload := s.tlsRetentionState.payloadBytes
	s.consumeTLSHandshake(len(hello))
	require.Len(t, s.tlsHandshake, 8)
	require.Equal(t, []int{8}, s.tlsHeaderPayloadEnds)
	require.Equal(t, before, s.tlsRetentionBudget().snapshot().Used)
	require.Equal(t, payload, s.tlsRetentionState.payloadBytes)
	require.Greater(t, payload, uint64(cap(s.tlsHandshake)))
	s.releaseTLSStorage()
	require.Zero(t, s.tlsRetentionBudget().snapshot().Used)
}

func TestTLSRetentionNativeConflictReleasesPendingEvidenceAndContext(t *testing.T) {
	r, d, _ := testRuntime(t, 64)
	t.Cleanup(r.Close)
	defer func() { require.NoError(t, d.Close(context.Background())) }()
	source := Source{NodeID: "node", CaptureSource: "tls-retention"}
	at := time.Unix(20, 0)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
	frame := pendingTLSRecord(testClientHello()[5:25])
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, frame, at)))
	s := onlyApplicationStream(t, r)
	require.Positive(t, s.tlsRetentionState.payloadBytes)
	require.Positive(t, s.tlsRetentionState.headerBytes)
	require.Positive(t, s.tlsRetentionState.contextBytes)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1002, false, []byte{2}, at)))
	require.True(t, s.integrityFailed)
	require.Equal(t, tlsRetentionState{}, s.tlsRetentionState)
	require.Equal(t, reassemblyMark{}, s.tlsContext)
	require.Nil(t, s.tlsHandshake)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestTLSRetentionWorkspaceRefusalFencesBeforeMetadataAndProjection(t *testing.T) {
	r, d, _ := testRuntime(t, 64)
	t.Cleanup(r.Close)
	defer func() { require.NoError(t, d.Close(context.Background())) }()
	require.NoError(t, r.ObservePacket(Source{NodeID: "node"}, tcpPacket(t, 40000, 443, 1000, true, nil, time.Unix(30, 0))))
	s := onlyApplicationStream(t, r)
	frame := testClientHello()
	mark := smtpRetentionMark("node", time.Unix(30, 0))
	tlsRetentionOffer(s, frame, mark)
	require.True(t, s.prepareTLSStorage(len(frame), mark))
	work, ok := tlsparser.HandshakeRetentionBytes(frame[5:])
	require.True(t, ok)
	b := s.tlsRetentionBudget()
	before := b.snapshot()
	held := before.Limit - before.Used - work + 1
	require.True(t, b.reserve(held, "workspace"))
	emitted := r.Stats().Emitted
	s.parseTLS()
	require.True(t, s.integrityFailed)
	require.Equal(t, emitted, r.Stats().Emitted)
	require.Positive(t, b.snapshot().WorkspaceRejected)
	require.Equal(t, tlsRetentionState{}, s.tlsRetentionState)
	b.release(held)
	r.EOF()
	require.Zero(t, b.snapshot().Used)
}

func TestTLSRetentionProjectionRefusalKeepsPendingOwnership(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	frame := testClientHello()
	mark := smtpRetentionMark("node", time.Unix(40, 0))
	tlsRetentionOffer(s, frame, mark)
	require.True(t, s.prepareTLSStorage(len(frame), mark))
	s.tlsHandshake = append(s.tlsHandshake, frame[5:]...)
	s.tlsRecordVersion = tlsparser.VersionTLS10
	s.mergeTLSContext(mark)
	native := tlsparser.NewParser().ParseHandshake(s.tlsRecordVersion, s.tlsHandshake)
	require.NotNil(t, native)
	projection, ok := tlsProjectionBytes(native)
	require.True(t, ok)
	work, ok := tlsparser.HandshakeRetentionBytes(s.tlsHandshake)
	require.True(t, ok)
	b := s.tlsRetentionBudget()
	before := b.snapshot().Used
	b.stats.Limit = before + work + projection - 1
	require.False(t, s.emitTLSHandshake(len(s.tlsHandshake)))
	require.Equal(t, before, b.snapshot().Used)
	require.Equal(t, frame[5:], s.tlsHandshake)
	require.Positive(t, b.snapshot().MetadataRejected)
	s.releaseTLSStorage()
	require.Zero(t, b.snapshot().Used)
}

func TestTLSRetentionCompleteHelloDropsDerivedOwnersAfterEmission(t *testing.T) {
	r, d, sink := testRuntime(t, 64)
	t.Cleanup(r.Close)
	source := Source{NodeID: "node", CaptureSource: "tls-complete"}
	at := time.Unix(50, 0)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
	frame := testClientHello()
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, frame, at)))
	s := onlyApplicationStream(t, r)
	require.Equal(t, tlsRetentionState{}, s.tlsRetentionState)
	require.Equal(t, reassemblyMark{}, s.tlsContext)
	require.Nil(t, s.tlsHandshake)
	require.Nil(t, s.tlsRanges)
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	found := false
	for _, event := range sink.events {
		if event.Kind() == events.KindTLS {
			found = true
			require.NotEmpty(t, event.(events.TLSEvent).JA3)
		}
	}
	require.True(t, found)
}
