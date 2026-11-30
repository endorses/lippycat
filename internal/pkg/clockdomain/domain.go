// Package clockdomain identifies independent expiry clocks within shared,
// bounded observation state. Domains are local ownership, never wire authority.
package clockdomain

import (
	"encoding/binary"
	"sync/atomic"
)

type Domain uint64

const (
	Live Domain = iota
	Replay
)

const Count = 2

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
