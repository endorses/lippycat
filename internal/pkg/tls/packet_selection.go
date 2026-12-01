//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"context"
	"errors"
	"time"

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
// Handshake excludes record headers; Ranges includes their ownership. It never
// denotes a synthetic original. Direction and ranges are native coordinates.
type PacketMessage struct {
	Handshake      []byte
	Metadata       *types.TLSMetadata
	Generation     uint64
	Direction      reassembly.TCPFlowDirection
	Ranges         []StreamRange
	CaptureInfo    gopacket.CaptureInfo
	TimestampKnown bool
}

// VisitRanges visits borrowed exact wire spans including every contributing TLS
// record header. A header shared by messages appears in each message owner.
func (m PacketMessage) VisitRanges(visit func(StreamRange)) {
	for _, r := range m.Ranges {
		visit(r)
	}
}

// PacketMessageProof owns the immutable result of completed-message selection.
// A nil proof denotes a completed nonmatch, rather than an unresolved frame.
type PacketMessageProof interface{ Bytes() int }

// ClientHelloCompletion borrows one validated ClientHello's metadata and
// physical source facts until the synchronous observer returns.
type ClientHelloCompletion struct {
	Scope, CheckedEncapsulation observationscope.Scope
	Network, Transport          gopacket.Flow
	CaptureTime                 time.Time
	Replay                      bool
	Metadata                    *types.TLSMetadata
}

// ClientHelloObserver may admit one hello using its completed contributor
// proof. This callback grants no authority to forward an original.
type ClientHelloObserver interface {
	ObservesTLSClientHellos() bool
	ObserveTLSClientHello(PacketMessageProof, ClientHelloCompletion)
}

// PacketSelectionProvider preflights every owned snapshot/proof allocation.
// Budget methods allocate nothing. Selected representations must fit their
// offered limit. Message selection uses evidence common to all contributors;
// original selection requires every message owner unless independent captured
// original-local evidence is sufficient. Nil owner proofs remain nonmatches.
// Methods must not reenter the packet processor or its tracker.
type PacketSelectionProvider interface {
	TLSPacketSnapshotBudget(capture.PacketInfo, int) (int, error)
	SnapshotTLSPacket(capture.PacketInfo, int) (PacketSelectionSnapshot, error)
	TLSMessageProofBudget(PacketSelectionSnapshot, int) (int, error)
	SelectTLSMessage(PacketSelectionSnapshot, PacketMessage, int) (PacketMessageProof, error)
	TLSOriginalOwnersBudget(PacketSelectionSnapshot, int, int) (int, error)
	SelectTLSOriginalOwners(PacketSelectionSnapshot, []PacketMessageProof, int) (PacketSelectedContribution, error)
}

// PacketSelectedContribution transfers its raw/proof ownership to producer
// custody. ForwardRetained must invoke release exactly once after rejection,
// sealing or discard, outside its batching lock; it must carry guard through
// both acceptance and sealing. A nil ForwardRetained is an ordinary nonmatch.
type PacketSelectedContribution struct {
	Bytes           int
	ForwardRetained func(capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
	// ForwardDetached is used after the finite replay owner releases its
	// forwarding, policy and graph locks.
	ForwardDetached func(context.Context, capture.PacketInfo, *data.PacketMetadata, func() bool, func()) error
}

// PacketLossReporter separates raw originals lost at an analysis boundary from
// normal predicate nonmatches and transport failures.
type PacketLossReporter interface{ RecordTLSLoss(string, uint64) }

// ErrPacketSelectionRejected denotes an intentional current-authority refusal,
// not analysis failure or transport loss. Producer guards retain their causes.
var ErrPacketSelectionRejected = errors.New("TLS packet selection rejected")
