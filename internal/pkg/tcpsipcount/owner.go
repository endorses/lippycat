// Package tcpsipcount owns cumulative TCP SIP diagnostics independently of
// parser factories, reassembly shards, and capture passes.
package tcpsipcount

import (
	"crypto/rand"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/counterutil"
)

type Kind uint8

const (
	EstablishedIdleRetentions Kind = iota
	PreRearmDiscardedChunks
	RearmRejectedChunks
	RearmKeepaliveChunks
	OrphanControls
	AcceptRejectedControls
	ReplacementDroppedBytes
)

type Snapshot struct {
	CounterEpoch              string
	CountersSaturated         bool
	EstablishedIdleRetentions uint64
	PreRearmDiscardedChunks   uint64
	RearmRejectedChunks       uint64
	RearmKeepaliveChunks      uint64
	OrphanControls            uint64
	AcceptRejectedControls    uint64
	ReplacementDroppedBytes   uint64
}

// Owner's zero value is usable but unqualified: only New establishes an epoch.
type Owner struct {
	mu    sync.Mutex
	value Snapshot
}

func New() *Owner { return &Owner{value: Snapshot{CounterEpoch: rand.Text()}} }

// Add records one diagnostic boundary. Unknown kinds and nil owners are inert.
func (o *Owner) Add(kind Kind, count uint64) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	var field *uint64
	switch kind {
	case EstablishedIdleRetentions:
		field = &o.value.EstablishedIdleRetentions
	case PreRearmDiscardedChunks:
		field = &o.value.PreRearmDiscardedChunks
	case RearmRejectedChunks:
		field = &o.value.RearmRejectedChunks
	case RearmKeepaliveChunks:
		field = &o.value.RearmKeepaliveChunks
	case OrphanControls:
		field = &o.value.OrphanControls
	case AcceptRejectedControls:
		field = &o.value.AcceptRejectedControls
	case ReplacementDroppedBytes:
		field = &o.value.ReplacementDroppedBytes
	default:
		return
	}
	next, overflow := counterutil.Sum(*field, count)
	*field = next
	o.value.CountersSaturated = o.value.CountersSaturated || overflow
}

func (o *Owner) Snapshot() Snapshot {
	if o == nil {
		return Snapshot{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.value
}
