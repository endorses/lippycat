// Package clockdomain identifies independent expiry clocks within shared,
// bounded observation state. Domains are local ownership, never wire authority.
package clockdomain

import (
	"encoding/binary"
	"sync/atomic"
	"time"
)

type Domain uint64

const (
	Live Domain = iota
	Replay
)

const Count = 2

// These two retention-only clocks belong to the live capture domain. They
// cannot be selected as a capture or replay domain. Prefix 2 is reserved for
// opaque replay identities.
const (
	NativeLiveFlow Domain = 3 + iota
	RemoteLiveFlow
)

func (d Domain) ValidRetention() bool { return d == NativeLiveFlow || d == RemoteLiveFlow || d.Valid() }

// Frontier is the inclusive progress timestamp for one retention clock.
type Frontier struct {
	Domain Domain
	Now    time.Time
}

// TimeFor selects the progress of a retained row without comparing timestamps
// across clocks. Callers normally have a single clock or three live clocks.
func TimeFor(domain Domain, frontiers []Frontier) (time.Time, bool) {
	for _, frontier := range frontiers {
		if frontier.Domain == domain {
			return frontier.Now, true
		}
	}
	return time.Time{}, false
}

const ownedReplay = uint64(1) << 63

var nextReplay atomic.Uint64

// NewReplay allocates an opaque local clock identity. It is never a wire
// authority. Its owner must retire the associated tracker clocks and state.
func NewReplay() Domain {
	id := nextReplay.Add(1)
	if id == 0 || id >= ownedReplay {
		panic("local replay clock identity exhausted")
	}
	return Domain(ownedReplay | id)
}

func (d Domain) Valid() bool {
	id := uint64(d) &^ ownedReplay
	return d == Live || d == Replay || uint64(d)&ownedReplay != 0 && id != 0 && id <= nextReplay.Load()
}

// Bytes preserves the complete identity in local scope hashes and namespaces.
func (d Domain) Bytes() [8]byte {
	var out [8]byte
	binary.LittleEndian.PutUint64(out[:], uint64(d))
	return out
}

func (d Domain) OwnedReplay() bool { return uint64(d)&ownedReplay != 0 }

// Prefix leaves legacy Live/Replay identities byte-for-byte unchanged.
func (d Domain) Prefix() string {
	if !d.OwnedReplay() {
		return string([]byte{byte(d)})
	}
	b := d.Bytes()
	return "\x02" + string(b[:])
}
