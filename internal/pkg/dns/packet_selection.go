package dns

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// PacketSelectionSnapshot owns immutable predicate lifetimes captured before
// original retention. Intersect must be pure and fit within the smaller input's
// Bytes, and must not consult current policy or retain its input arguments.
type PacketSelectionSnapshot interface {
	Bytes() int
	Intersect(PacketSelectionSnapshot, int) (PacketSelectionSnapshot, error)
}

// PacketMessage borrows one fully validated message until selection returns.
// Wire excludes the TCP length prefix; FrameBytes includes it. It never denotes
// a synthetic original. Direction and sequence are native generation coordinates.
type PacketMessage struct {
	Wire           []byte
	Metadata       *types.DNSMetadata
	Generation     uint64
	Direction      reassembly.TCPFlowDirection
	StartSequence  reassembly.Sequence
	FrameBytes     int
	CaptureInfo    gopacket.CaptureInfo
	TimestampKnown bool
	// These immutable values borrow the validated physical source and checked
	// ordered path. They exclude framing/policy-generation sharing decisions.
	ObservationScope          observationscope.Scope `json:"-" yaml:"-"`
	CheckedEncapsulationScope observationscope.Scope `json:"-" yaml:"-"`
}

// PacketMessageProof owns the immutable result of completed-message selection.
// A nil proof denotes a completed nonmatch, rather than an unresolved frame.
type PacketMessageProof interface{ Bytes() int }

// PacketSelectionProvider preflights every owned snapshot/proof allocation.
// Budget methods allocate nothing. Selected representations must fit their
// offered limit. Message selection uses evidence common to all contributors;
// original selection requires every message owner unless independent captured
// original-local evidence is sufficient. Nil owner proofs remain nonmatches.
// Methods must not reenter the packet processor or its tracker.
type PacketSelectionProvider interface {
	DNSPacketSnapshotBudget(capture.PacketInfo, int) (int, error)
	SnapshotDNSPacket(capture.PacketInfo, int) (PacketSelectionSnapshot, error)
	DNSMessageProofBudget(PacketSelectionSnapshot, int) (int, error)
	SelectDNSMessage(PacketSelectionSnapshot, PacketMessage, int) (PacketMessageProof, error)
	DNSOriginalOwnersBudget(PacketSelectionSnapshot, int, int) (int, error)
	SelectDNSOriginalOwners(PacketSelectionSnapshot, []PacketMessageProof, int) (PacketSelectedContribution, error)
}

// TCPCompletionObserver borrows a validated message and one of its original
// contributors for a synchronous normalized-output decision. It does not own
// packet publication and must not reenter the processor.
type TCPCompletionObserver interface {
	ObserveDNSTCPCompletion(PacketSelectionSnapshot, PacketMessageProof, PacketMessage, capture.PacketInfo)
}

// PacketSelectedContribution transfers its raw/proof ownership to producer
// custody. ForwardRetained must invoke release exactly once after rejection,
// sealing or discard, outside its batching lock; it must carry guard through
// both acceptance and sealing. A nil ForwardRetained is an ordinary nonmatch.
type PacketSelectedContribution struct {
	Bytes           int
	ForwardRetained func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
	// ForwardDetached is used by finite replay after it releases processing
	// admission. It can wait for capacity and follows the same ownership rules.
	ForwardDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
}

// PacketLossReporter separates raw originals lost at an analysis boundary from
// normal predicate nonmatches and transport failures.
type PacketLossReporter interface{ RecordDNSLoss(string, uint64) }

// ErrPacketSelectionRejected denotes an intentional current-authority refusal,
// not analysis failure or transport loss. Producer guards retain their causes.
var ErrPacketSelectionRejected = errors.New("DNS packet selection rejected")
