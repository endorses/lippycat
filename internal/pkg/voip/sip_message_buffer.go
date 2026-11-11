package voip

import (
	"fmt"
	"math"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
)

type sipMessageBuffer struct {
	owner *sipretention.Owner
	lease *sipretention.Lease
	data  []byte
	limit int
}

func (b *sipMessageBuffer) grow(add int) error {
	if add < 0 || b.limit <= 0 || len(b.data) > b.limit || add > b.limit-len(b.data) {
		return fmt.Errorf("SIP message exceeds configured size bound")
	}
	needed := len(b.data) + add
	if needed <= cap(b.data) {
		return nil
	}
	capacity := needed
	if cap(b.data) <= math.MaxInt/2 {
		capacity = max(capacity, min(b.limit, 2*cap(b.data)))
	}
	claim, err := b.owner.TryReserve(uint64(capacity), 0)
	if err != nil {
		return err
	}
	storage := make([]byte, len(b.data), capacity)
	copy(storage, b.data)
	b.lease.Release()
	b.lease, b.data = claim, storage
	return nil
}

func (b *sipMessageBuffer) appendString(text string) error {
	if err := b.grow(len(text)); err != nil {
		return err
	}
	b.data = append(b.data, text...)
	return nil
}
