package pipeline

import (
	"math"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
)

// reserveDiskReplaySourceText transfers the decoded source strings from wire
// scratch to one batch-owned backing. The legacy format carries three shared
// batch identifiers and one interface name per packet. Live source strings
// belong to their existing configuration or capture owner.
func (b *PacketBatch) reserveDiskReplaySourceText(replay *payloadbudget.Credit) error {
	offsets := map[string]int{
		b.Source.NodeID:            0,
		b.Source.ProducerSessionID: 0,
		b.Source.CaptureEpoch:      0,
	}
	for _, packet := range b.Packets {
		offsets[packet.Source.InterfaceName] = 0
	}
	delete(offsets, "")
	var size int
	for text := range offsets {
		if len(text) > math.MaxInt-size {
			return payloadbudget.ErrTooLarge
		}
		size += len(text)
	}
	if size == 0 {
		return nil
	}
	if err := replay.EnsureRemaining(uint64(size)); err != nil {
		return err
	}
	credit, err := replay.TransferMetadata(uint64(size))
	if err != nil {
		return err
	}

	var backing strings.Builder
	backing.Grow(size)
	for text := range offsets {
		offsets[text] = backing.Len()
		backing.WriteString(text)
	}
	shared := backing.String()
	lookup := func(text string) string {
		if text == "" {
			return ""
		}
		start := offsets[text]
		return shared[start : start+len(text)]
	}
	b.Source.NodeID = lookup(b.Source.NodeID)
	b.Source.ProducerSessionID = lookup(b.Source.ProducerSessionID)
	b.Source.CaptureEpoch = lookup(b.Source.CaptureEpoch)
	for _, packet := range b.Packets {
		packet.Source.NodeID = b.Source.NodeID
		packet.Source.ProducerSessionID = b.Source.ProducerSessionID
		packet.Source.CaptureEpoch = b.Source.CaptureEpoch
		packet.Source.InterfaceName = lookup(packet.Source.InterfaceName)
	}
	b.diskSourceText = credit
	return nil
}
