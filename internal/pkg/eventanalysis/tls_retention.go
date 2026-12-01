package eventanalysis

import (
	"math"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	tlsparser "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// The event runtime remains the shared admission owner. The framer only
// adapts its existing reservation categories; it creates no sibling allowance.
func (b *analysisRetentionBudget) ReserveTLS(n uint64, kind string) bool { return b.reserve(n, kind) }
func (b *analysisRetentionBudget) ReleaseTLS(n uint64)                   { b.release(n) }
func (b *analysisRetentionBudget) RejectTLS(kind string) bool            { return b.reject(kind) }

type tlsApplicationRanges []applicationSequenceRange

func (r tlsApplicationRanges) RangeCount() int { return len(r) }
func (r tlsApplicationRanges) Range(i int) tlsparser.StreamRange {
	return tlsparser.StreamRange{Begin: r[i].begin, End: r[i].end, Sequence: r[i].sequence}
}
func (s *applicationStream) tlsRetentionBudget() *analysisRetentionBudget {
	if s.runtime == nil {
		return nil
	}
	return s.runtime.reassemblyRetention
}
func mergeTLSMarks(first, last reassemblyMark) reassemblyMark {
	first.ci = last.ci
	if last.ctx.scope == events.CaptureScopeFiltered {
		first.ctx.scope = events.CaptureScopeFiltered
	}
	first.ctx.partial = first.ctx.partial || last.ctx.partial
	first.ctx.timestampUnavailable = first.ctx.timestampUnavailable || last.ctx.timestampUnavailable
	return first
}
func (s *applicationStream) nextTLSContext(mark reassemblyMark) reassemblyMark {
	if !s.tlsFramer.ContextSet {
		return mark
	}
	return mergeTLSMarks(s.tlsFramer.Context, mark)
}
func (s *applicationStream) tlsHooks() tlsparser.StreamHooks[reassemblyMark] {
	return tlsparser.StreamHooks[reassemblyMark]{
		MaxBytes: maxReassembledApplicationBytes, Budget: s.tlsRetentionBudget(),
		Merge: mergeTLSMarks, ContextBytes: smtpRetainedContextBytes,
		Emit: func(message tlsparser.StreamMessage[reassemblyMark]) bool { return s.emitTLSMessage(message) },
	}
}
func (s *applicationStream) prepareTLSStorage(count int, mark reassemblyMark) bool {
	if count > len(s.buffer) {
		return s.tlsRetentionBudget().reject("buffer")
	}
	return s.tlsFramer.PrepareRecord(count, tlsApplicationRanges(s.bufferRanges), mark, s.tlsHooks())
}
func (s *applicationStream) releaseTLSStorage() { s.tlsFramer.Close(s.tlsRetentionBudget()) }

func tlsProjectionBytes(m *types.TLSMetadata) (uint64, bool) {
	n := uint64(unsafe.Sizeof(data.TLSMetadata{})) + uint64(unsafe.Sizeof(data.PacketMetadata{})) + uint64(unsafe.Sizeof(events.TLSEvent{}))
	vectors := uint64(len(m.CipherSuites)) + uint64(len(m.Extensions)) + uint64(len(m.SupportedGroups)) + uint64(len(m.SignatureAlgos)) + uint64(len(m.ECPointFormats)) + uint64(len(m.SupportedVersions))
	if vectors > (math.MaxUint64-n)/4 {
		return 0, false
	}
	n += 4 * vectors
	// TLSToProto's ALPN append can retain rounded descriptor capacity; cover two
	// growth generations plus spare slots. Strings borrow parser-owned backing.
	protocols := uint64(len(m.ALPNProtocols))
	const descriptor = uint64(unsafe.Sizeof(""))
	if n > math.MaxUint64-4*descriptor || protocols > (math.MaxUint64-n-4*descriptor)/(4*descriptor) {
		return 0, false
	}
	n += (4*protocols + 4) * descriptor
	// MapTLS formats cipher/curve as six-byte hex strings with bounded fmt work.
	if n > math.MaxUint64-2*(6+64) {
		return 0, false
	}
	n += 2 * (6 + 64)
	return n, true
}

// emitTLSHandshake is used by retention qualification to exercise admission
// independently of Feed. Production completion comes from the shared callback.
func (s *applicationStream) emitTLSHandshake(count int) bool {
	if !s.emitTLSMessage(s.tlsFramer.Message(count)) {
		return false
	}
	s.tlsFramer.Consume(count, s.tlsHooks())
	return true
}

func (s *applicationStream) emitTLSMessage(message tlsparser.StreamMessage[reassemblyMark]) bool {
	b := s.tlsRetentionBudget()
	work, ok := tlsparser.HandshakeRetentionBytes(message.Handshake)
	if !ok {
		return b.reject("workspace")
	}
	if !b.reserve(work, "workspace") {
		return false
	}
	defer b.release(work)
	metadata := tlsparser.NewParser().ParseHandshake(message.RecordVersion, message.Handshake)
	if metadata == nil {
		s.runtime.addOwnedCounter(&s.runtime.stats.Invalid, 1)
		return true
	}
	projection, ok := tlsProjectionBytes(metadata)
	if !ok {
		return b.reject("metadata")
	}
	if !b.reserve(projection, "metadata") {
		return false
	}
	defer b.release(projection)
	// Preserve context/source custody through emission even when consuming the
	// last handshake detaches its framing evidence. Drain release follows emit.
	mark := message.Context
	s.emitTLS(mark, protocolmeta.TLSToProto(metadata))
	return true
}
