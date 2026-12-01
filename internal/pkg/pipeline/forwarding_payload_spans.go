package pipeline

// AppendForwardingPayloadSpans borrows every immutable byte span held by a
// queued packet. The shared interval owner deduplicates overlapping backings.
// TCP contributors are separate allocations from the synthesized analysis view.
func (p *PacketEnvelope) AppendForwardingPayloadSpans(dst [][]byte) [][]byte {
	if p == nil {
		return dst
	}
	if len(p.Data) != 0 {
		dst = append(dst, p.Data)
	}
	if backing := p.PhysicalBacking(); backing != nil && len(backing.Data()) != 0 {
		dst = append(dst, backing.Data())
	}
	if p.RADIUS != nil && len(p.RADIUS.Packet) != 0 {
		dst = append(dst, p.RADIUS.Packet)
	}
	if p.Metadata != nil && len(p.Metadata.Payload) != 0 {
		dst = append(dst, p.Metadata.Payload)
	}
	for _, record := range p.TCPOriginals {
		if data := record.Data(); len(data) != 0 {
			dst = append(dst, data)
		}
	}
	return dst
}
