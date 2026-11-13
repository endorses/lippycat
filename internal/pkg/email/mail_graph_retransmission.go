//go:build hunter || tap || all

package email

import (
	"bytes"
	"fmt"
	"math"

	"github.com/google/gopacket/layers"
)

// graphPayload borrows the store's original. The semantic span must describe
// exactly its TCP payload; malformed or unknown coordinates supply no history.
func graphPayload(r *mailGraphOriginal) []byte {
	if r == nil || r.released || r.info.Packet == nil || r.end-r.begin > math.MaxInt {
		return nil
	}
	tcp, ok := r.info.Packet.TransportLayer().(*layers.TCP)
	if !ok || int64(len(tcp.Payload)) != r.end-r.begin {
		return nil
	}
	return tcp.Payload
}

// replayRetainedPrefix only uses an earlier live original whose bytes match.
// Its edge pointer, rather than an owner ID lookup, supplies retained authority.
// No payload or historical range array is copied. Leased originals remain live
// until publication releases both raw bytes and graph summaries.
func (g *mailOwnershipGraph) replayRetainedPrefix(ref mailOriginalRef, through int64) error {
	r, err := g.original(ref)
	if err != nil {
		return err
	}
	if g.closed || r.leased || through < r.covered || through > r.end {
		return fmt.Errorf("invalid retained mail replay span")
	}
	payload := graphPayload(r)
	if payload == nil {
		if through == r.covered {
			return nil
		}
		return g.assignRange(ref, smtpOwnedRange{begin: r.covered, end: through, kind: smtpOwnershipUnavailable})
	}
	// Preflight every retained overlapping byte before changing any descriptor or
	// owner reference. A conflict refuses the whole replay, even if a different
	// source could have supplied matching history.
	for source := g.live; source != nil; source = source.liveNext {
		if source.id >= r.id || source.direction != r.direction {
			continue
		}
		old := graphPayload(source)
		if old == nil {
			continue
		}
		begin, end := max(r.begin, source.begin), min(r.end, source.end)
		if begin < end && !bytes.Equal(payload[begin-r.begin:end-r.begin], old[begin-source.begin:end-source.begin]) {
			return fmt.Errorf("conflicting retained mail overlap")
		}
	}
	for r.covered < through {
		var selected *mailGraphRange
		var source *mailGraphOriginal
		next := through
		for candidate := g.live; candidate != nil; candidate = candidate.liveNext {
			if candidate.id >= r.id || candidate.direction != r.direction || graphPayload(candidate) == nil {
				continue
			}
			for n := candidate.ranges; n != nil; n = n.next {
				if n.value.end <= r.covered || n.value.begin >= through {
					continue
				}
				if n.value.begin > r.covered {
					next = min(next, n.value.begin)
					continue
				}
				selected = n
				source = candidate
				break
			}
			if selected != nil {
				break
			}
		}
		if selected == nil {
			if err := g.assignRange(ref, smtpOwnedRange{begin: r.covered, end: next, kind: smtpOwnershipUnavailable}); err != nil {
				return err
			}
			continue
		}
		value := selected.value
		value.begin = r.covered
		value.end = min(value.end, through)
		var owner *mailGraphOwner
		if value.kind == smtpOwnershipTransaction {
			for e := source.edges; e != nil; e = e.next {
				if e.owner.id == value.transaction {
					owner = e.owner
					break
				}
			}
			if owner == nil {
				return fmt.Errorf("retained mail classification lacks owner edge")
			}
		}
		if err := g.assignClassifiedRange(ref, value, false, owner, true); err != nil {
			return err
		}
	}
	return nil
}

// compareGraphRetainedOverlap counts each differing incoming payload byte at
// most once across all live originals. seq is the first incoming payload byte,
// after SYN adjustment by the caller. Serial arithmetic supports wraparound;
// configured packet bounds keep spans below TCP's ambiguous half-space.
func (s *MailBufferStore) compareGraphRetainedOverlap(session *MailBufferSession, direction int, seq uint32, incoming []byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	g := sessionMailGraph(session)
	if !s.ownsLocked(session) || session.failed || g == nil || direction < 0 || direction > 1 || len(incoming) > math.MaxInt32 {
		return 0
	}
	var conflicts uint64
	for i, value := range incoming {
		for r := g.live; r != nil; r = r.liveNext {
			if r.direction != direction || r.info.Packet == nil {
				continue
			}
			tcp, ok := r.info.Packet.TransportLayer().(*layers.TCP)
			if !ok || len(tcp.Payload) > math.MaxInt32 {
				continue
			}
			start := tcp.Seq
			if tcp.SYN {
				start++
			}
			offset := int64(int32(seq + uint32(i) - start))
			if offset >= 0 && offset < int64(len(tcp.Payload)) && tcp.Payload[offset] != value {
				conflicts++
				break
			}
		}
	}
	return conflicts
}
