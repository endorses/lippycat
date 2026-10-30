package reassembly

// DiscontinuityReason identifies a loss of application-stream continuity. A
// consumer may recover from some gaps, but conflicting retained bytes are not a
// choice between equivalent retransmissions.
type DiscontinuityReason uint8

const (
	ConflictingOverlap DiscontinuityReason = iota + 1
	SequenceGap
	QueueOverflow
)

// Discontinuity describes one synchronous integrity notification. For
// ConflictingOverlap, Sequence is the incoming payload's first sequence number,
// with SYN already accounted for; other reasons may leave it unspecified.
// Bytes counts differing retained bytes from the detecting owner for
// ConflictingOverlap, not a union across every native/application copy;
// MissingBytes describes a known sequence gap when available. Neither counts
// packets lost.
// Context belongs to the caller and must not be retained without taking an
// owned snapshot. The notification contains no payload history.
type Discontinuity struct {
	Reason       DiscontinuityReason
	Direction    TCPFlowDirection
	Sequence     Sequence
	Bytes        int
	MissingBytes int
	Context      AssemblerContext
}

// StreamDiscontinuityObserver is an optional synchronous stream-integrity hook.
// It runs under the connection lock before conflicting data can be delivered or
// retained pages released. It must not block or call back into the assembler.
// Consumers of strict reassembly must discard ambiguous parser state and avoid
// treating subsequent ReassemblyComplete as successful application framing.
type StreamDiscontinuityObserver interface {
	ReassemblyDiscontinuity(Discontinuity)
}

// StreamRetainedOverlapChecker compares incoming payload with raw bytes still
// owned by an application parser or worker after delivery from reassembly. The
// sequence is the incoming payload's first sequence number, with SYN accounted
// for. Return the number of differing retained bytes, or zero if none conflict.
// Only live owned bytes in the supplied direction may participate; released
// bytes are not history, and native queued/KeepFrom pages must not be counted
// again. Multiple application copies of one wire byte count only once.
//
// The callback runs synchronously under the connection lock during strict
// preflight, before Accept, age refresh, mutation or delivery. Incoming bytes are
// borrowed for this call only. The checker must not block or call the assembler.
// On conflict, reassembly invokes StreamDiscontinuityObserver through its normal
// failed-generation path. An asynchronous owner may atomically fence semantic
// handoffs before returning a conflict; it must not otherwise advance parsing
// or publish observations. Bytes report the detecting owner's differences,
// rather than a union across every native/application copy.
type StreamRetainedOverlapChecker interface {
	CompareRetainedOverlap(direction TCPFlowDirection, sequence Sequence, incoming []byte) int
}
