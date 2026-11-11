package eventanalysis

import (
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func smtpRetentionStream(limit uint64) *applicationStream {
	return &applicationStream{runtime: &Runtime{reassemblyRetention: &analysisRetentionBudget{stats: AnalysisRetentionStats{Limit: limit}}}}
}
func smtpRetentionMark(node string, at time.Time) reassemblyMark {
	ctx := reassemblyContext{source: Source{NodeID: node, ProcessorNodeIDs: []string{"relay-" + node}}, namespace: "scope-" + node}
	return reassemblyMark{ctx: ctx, ci: gopacket.CaptureInfo{Timestamp: at, AncillaryData: []any{ctx}}}
}
func smtpRetentionLine(s *applicationStream, text string, sequence reassembly.Sequence) {
	s.buffer = []byte(text)
	s.bufferRanges = []applicationSequenceRange{{begin: 0, end: len(text), sequence: sequence}}
}

func TestSMTPRetentionReplacementReservesOldAndNewBeforeCopy(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	mark := smtpRetentionMark("owner", time.Unix(1, 0))
	smtpRetentionLine(s, "MAIL", 100)
	require.True(t, s.retainSMTPLine(4, mark))
	budget := s.smtpRetentionBudget()
	before := budget.snapshot()
	evidence := &s.smtpEvidence[0]
	ranges := &s.smtpRanges[0]
	smtpRetentionLine(s, "FROM", 104)
	// Replacing capacity four with eight requires eight additional bytes while
	// the original four-byte allocation is still alive.
	budget.stats.Limit = before.Used + 7
	require.False(t, s.retainSMTPLine(4, mark))
	require.Equal(t, "MAIL", string(s.smtpEvidence))
	require.Same(t, evidence, &s.smtpEvidence[0])
	require.Same(t, ranges, &s.smtpRanges[0])
	require.Equal(t, before.Used, budget.snapshot().Used)
	require.EqualValues(t, 1, budget.snapshot().BufferRejected)
	budget.stats.Limit = 1 << 20
	require.True(t, s.retainSMTPLine(4, mark))
	require.Equal(t, "MAILFROM", string(s.smtpEvidence))
	require.Len(t, s.smtpRanges, 1, "contiguous wire authority coalesces")
	require.GreaterOrEqual(t, budget.snapshot().Peak, before.Used+8)
	s.releaseSMTPStorage()
	require.Zero(t, budget.snapshot().Used)
	s.releaseSMTPStorage()
	require.Zero(t, budget.snapshot().Used)
}

func TestSMTPRetentionMetadataRefusalRollsBackProvisionalPayload(t *testing.T) {
	s := smtpRetentionStream(4)
	smtpRetentionLine(s, "MAIL", 100)
	require.False(t, s.retainSMTPLine(4, smtpRetentionMark("owner", time.Unix(1, 0))))
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
	require.EqualValues(t, 1, s.smtpRetentionBudget().snapshot().MetadataRejected)
	require.Zero(t, s.smtpRetentionBudget().snapshot().BufferRejected)
	require.Nil(t, s.smtpEvidence)
	require.Nil(t, s.smtpRanges)
	require.False(t, s.smtpContextSet)
	require.Equal(t, smtpRetentionState{}, s.smtpRetentionState)
}

func TestSMTPRetentionRangeRefusalPreservesUnrelatedWireGaps(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	mark := smtpRetentionMark("owner", time.Unix(1, 0))
	smtpRetentionLine(s, "MAIL", 100)
	require.True(t, s.retainSMTPLine(4, mark))
	smtpRetentionLine(s, "F", 200)
	require.True(t, s.retainSMTPLine(1, mark))
	require.Greater(t, cap(s.smtpEvidence), len(s.smtpEvidence))
	require.Len(t, s.smtpRanges, 2)
	before := s.smtpRetentionBudget().snapshot()
	// A skipped control line creates a new wire range even though evidence is
	// adjacent in its own buffer. Exhaust only the range replacement allowance.
	smtpRetentionLine(s, "R", 300)
	s.smtpRetentionBudget().stats.Limit = before.Used + 4*uint64(unsafe.Sizeof(applicationSequenceRange{})) - 1
	require.False(t, s.retainSMTPLine(1, mark))
	require.Equal(t, before.Used, s.smtpRetentionBudget().snapshot().Used)
	require.Equal(t, "MAILF", string(s.smtpEvidence))
	require.Len(t, s.smtpRanges, 2)
	require.EqualValues(t, 1, s.smtpRetentionBudget().snapshot().MetadataRejected)
	s.smtpRetentionBudget().stats.Limit = 1 << 20
	require.True(t, s.retainSMTPLine(1, mark))
	require.Len(t, s.smtpRanges, 3)
	require.Equal(t, reassembly.Sequence(300), s.smtpRanges[2].sequence)
	s.releaseSMTPStorage()
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
}

func TestSMTPRetentionMergedContextKeepsBothCaptureReferents(t *testing.T) {
	s := smtpRetentionStream(1 << 20)
	first := smtpRetentionMark("first", time.Unix(1, 0))
	smtpRetentionLine(s, "MAIL", 100)
	require.True(t, s.retainSMTPLine(4, first))
	last := smtpRetentionMark("last", time.Time{})
	smtpRetentionLine(s, "FROM", 104)
	require.True(t, s.retainSMTPLine(4, last))
	require.Equal(t, "last", s.smtpContext.ctx.source.NodeID)
	ancillary, ok := captureContext(s.smtpContext.ci)
	require.True(t, ok)
	require.Equal(t, "first", ancillary.source.NodeID, "missing time preserves the earlier capture record")
	require.GreaterOrEqual(t, s.smtpRetentionState.contextBytes, contextRetentionBytes(s.smtpContext.ctx)+contextRetentionBytes(ancillary))
	s.releaseSMTPStorage()
	require.Equal(t, reassemblyMark{}, s.smtpContext)
	require.Zero(t, s.smtpRetentionBudget().snapshot().Used)
}

func TestSMTPRetentionRealTransactionsReleaseBothDirections(t *testing.T) {
	for _, boundary := range []string{"eof", "reset", "close", "expiry", "conflict", "rset", "complete"} {
		t.Run(boundary, func(t *testing.T) {
			r, s, send := smtpOwnershipRuntime(t)
			text := "MAIL FROM:<alice@example.test>\r\nRCPT TO:<bob@example.test>\r\n"
			send(1001, text)
			require.Positive(t, s.smtpRetentionState.evidenceBytes)
			require.Positive(t, s.smtpRetentionState.contextBytes)
			before := s.smtpRetentionState
			used := r.ReassemblyRetentionStats().Used
			send(1001, text)
			require.Equal(t, before, s.smtpRetentionState, "identical retransmission acquires no additional evidence")
			require.Equal(t, used, r.ReassemblyRetentionStats().Used)
			sequence := uint32(1001 + len(text))
			if boundary != "rset" {
				data := "DATA\r\nSubject: retained\r\n\r\nbody\r\n"
				send(sequence, data)
				sequence += uint32(len(data))
				require.NotNil(t, s.reverse)
				require.Positive(t, s.reverse.smtpRetentionState.evidenceBytes, "captured DATA authorization owns server evidence")
			}
			reverse := s.reverse
			switch boundary {
			case "eof":
				r.EOF()
			case "reset":
				require.NoError(t, r.Reset())
			case "close":
				r.Close()
			case "expiry":
				r.Expire(time.Unix(12000, 0).Add(6 * time.Minute))
			case "conflict":
				send(1001, "MAIL FROM:<other@example.test>\r\n")
				require.True(t, s.integrityFailed)
			case "rset":
				send(sequence, "RSET\r\n")
			case "complete":
				send(sequence, ".\r\n")
			}
			require.Equal(t, smtpRetentionState{}, s.smtpRetentionState)
			require.Nil(t, s.smtpEvidence)
			require.Nil(t, s.smtpRanges)
			require.False(t, s.smtpContextSet)
			if reverse != nil {
				require.Equal(t, smtpRetentionState{}, reverse.smtpRetentionState)
			}
			if boundary == "conflict" || boundary == "rset" || boundary == "complete" {
				r.EOF()
			}
			require.Zero(t, r.ReassemblyRetentionStats().Used)
		})
	}
}

func TestSMTPRetentionRefusalWithActiveParserScratch(t *testing.T) {
	r, s, _ := smtpOwnershipRuntime(t)
	mark := smtpRetentionMark("owner", time.Unix(1, 0))
	smtpRetentionLine(s, "MAIL FROM:<alice@example.test>\r\n", 1001)
	s.marks = []reassemblyMark{{end: len(s.buffer), ctx: mark.ctx, ci: mark.ci}}
	require.True(t, s.ensureSMTPParser())
	release, ok := s.beginSMTPLine(len(s.buffer))
	require.True(t, ok)
	before := r.ReassemblyRetentionStats()
	held := before.Limit - before.Used - uint64(len(s.buffer))
	require.True(t, r.framingRetention().reserve(held, "workspace"))
	require.False(t, s.retainSMTPLine(len(s.buffer), mark))
	s.abortIntegrity()
	require.True(t, s.integrityFailed)
	require.Zero(t, s.smtpOffset, "failed retention must not consume the semantic line")
	require.Nil(t, s.smtpEvidence)
	require.Equal(t, smtpRetentionState{}, s.smtpRetentionState)
	require.Positive(t, r.ReassemblyRetentionStats().MetadataRejected)
	r.framingRetention().release(held)
	release()
	r.EOF()
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}
