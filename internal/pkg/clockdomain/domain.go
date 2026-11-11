// Package clockdomain identifies independent expiry clocks within shared,
// bounded observation state. Domains are local ownership, never wire authority.
package clockdomain

type Domain uint8

const (
	Live Domain = iota
	Replay
)

const Count = 2

func (d Domain) Valid() bool { return d == Live || d == Replay }
