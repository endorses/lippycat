package packetview

import (
	"errors"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Decode stops at the current outer encapsulation and fences unsupported or
// incomplete views before publication. No standard VXLAN decoder can
// recursively enter inner frames.
func Decode(data []byte, link layers.LinkType) View { return fence(DecodeOuter(data, link)) }

// DecodeOuter exposes bounded current-envelope layers only to transformation
// owners. Never publish its Packet directly to semantic consumers; use Apply
// or Decode for the final fenced view.
func DecodeOuter(data []byte, link layers.LinkType) View {
	state := &decodeState{}
	var decoder gopacket.Decoder = link
	// The distinct raw-IP DLTs have no decoder entry in the vendored gopacket
	// link table. Their declared family still selects the first header exactly.
	switch link {
	case layers.LinkTypeIPv4:
		decoder = layers.LayerTypeIPv4
	case layers.LinkTypeIPv6:
		decoder = layers.LayerTypeIPv6
	}
	packet := gopacket.NewPacket(data, outerDecoder{decoder: decoder, state: state}, gopacket.DecodeOptions{NoCopy: true, DecodeStreamsAsDatagrams: true})
	status := Terminal
	if state.depth {
		status = DepthExceeded
	} else if state.unsupported || packet.ErrorLayer() != nil || packet.Metadata().Truncated || packet.Layer(layers.LayerTypeVXLAN) != nil || packet.Layer(layers.LayerTypeIPSecESP) != nil || packet.Layer(layers.LayerTypeIPv6Fragment) != nil {
		status = Opaque
	}
	return View{Packet: packet, LinkType: link, Status: status}
}

type decodeState struct {
	encaps             int
	count              int
	network            bool
	link               bool
	depth, unsupported bool
}
type outerDecoder struct {
	decoder gopacket.Decoder
	state   *decodeState
}

func (d outerDecoder) Decode(data []byte, p gopacket.PacketBuilder) error {
	return d.decoder.Decode(data, &outerBuilder{PacketBuilder: p, state: d.state})
}

type outerBuilder struct {
	gopacket.PacketBuilder
	state *decodeState
	last  gopacket.Layer
}

func (p *outerBuilder) AddLayer(layer gopacket.Layer) {
	p.last = layer
	switch layer.(type) {
	case *layers.PPPoE, *layers.PPP, *layers.MPLS, *layers.GRE, *layers.LLC, *layers.SNAP:
		p.state.unsupported = true
	}
	p.state.count++
	if _, ok := layer.(*layers.Dot1Q); ok {
		p.state.encaps++
		if p.state.encaps > MaxSteps {
			p.state.depth = true
		}
	}
	p.PacketBuilder.AddLayer(layer)
}
func (p *outerBuilder) SetLinkLayer(layer gopacket.LinkLayer) {
	if p.state.link {
		p.state.unsupported = true
		return
	}
	p.state.link = true
	p.PacketBuilder.SetLinkLayer(layer)
}
func (p *outerBuilder) SetNetworkLayer(layer gopacket.NetworkLayer) {
	if p.state.network {
		p.state.unsupported = true
		return
	}
	p.state.network = true
	p.PacketBuilder.SetNetworkLayer(layer)
}
func (p *outerBuilder) NextDecoder(next gopacket.Decoder) error {
	// Sixteen encapsulation facts plus at most sixteen extension headers and
	// fixed link/network/transport/application framing fit this local envelope.
	if p.state.depth || p.state.count >= 2*MaxSteps+8 {
		p.state.depth = true
		return errors.New("packet view decoding depth exceeded")
	}
	// IP-in-IP and GRE are outside the supported recipe operations. Stop
	// before their decoders can allocate or publish an inner network layer,
	// including when the encapsulated header itself is malformed.
	if kind, ok := next.(gopacket.LayerType); ok && p.state.network {
		switch kind {
		case layers.LayerTypeIPv4, layers.LayerTypeIPv6, layers.LayerTypeGRE:
			p.state.unsupported = true
		}
	}
	switch last := p.last.(type) {
	case *layers.VXLAN, *layers.IPSecESP, *layers.IPv6Fragment, *layers.TCP:
		return gopacket.DecodePayload.Decode(p.last.LayerPayload(), p)
	case *layers.UDP:
		if last.DstPort == 4789 {
			return layers.LayerTypeVXLAN.Decode(last.Payload, p)
		}
		return gopacket.DecodePayload.Decode(last.Payload, p)
	}
	if p.state.unsupported {
		return gopacket.DecodePayload.Decode(p.last.LayerPayload(), p)
	}
	return next.Decode(p.last.LayerPayload(), p)
}

// Opaque views retain forensic bytes/metadata and link framing, but every
// semantic accessor is fenced. Re-decoding Data requires an explicit new owner.
type opaquePacket struct {
	gopacket.Packet
	status   Status
	metadata gopacket.PacketMetadata
}

// StatusStamp is an immutable carrier through legacy packet-only metadata
// wrappers. Only this package creates it; it carries no source authority.
type StatusStamp struct{ status Status }

func (p *opaquePacket) Metadata() *gopacket.PacketMetadata { return &p.metadata }

// StampStatus installs immutable status before publication. Callers replacing
// owned packet metadata explicitly preserve this carrier; readers never mutate it.
func StampStatus(packet gopacket.Packet, status Status) {
	if packet == nil || packet.Metadata() == nil {
		return
	}
	metadata := packet.Metadata()
	items := make([]any, 0, len(metadata.AncillaryData)+1)
	for _, item := range metadata.AncillaryData {
		if _, old := item.(StatusStamp); !old {
			items = append(items, item)
		}
	}
	if status != Terminal {
		items = append(items, StatusStamp{status: status})
	}
	metadata.AncillaryData = items
}

func fence(view View) View {
	if view.Status == Terminal {
		return view
	}
	packet := &opaquePacket{Packet: view.Packet, status: view.Status, metadata: *view.Packet.Metadata()}
	StampStatus(packet, view.Status)
	view.Packet = packet
	return view
}

// Validated outer network facts remain available for independent IP/CIDR
// selection. No transport, application or inner-network accessor can escape.
func (p *opaquePacket) NetworkLayer() gopacket.NetworkLayer {
	switch ip := p.Packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Version == 4 && ip.IHL >= 5 && len(ip.Contents) >= int(ip.IHL)*4 {
			return ip
		}
	case *layers.IPv6:
		if ip.Version == 6 && len(ip.Contents) >= 40 {
			return ip
		}
	}
	return nil
}
func (p *opaquePacket) TransportLayer() gopacket.TransportLayer     { return nil }
func (p *opaquePacket) ApplicationLayer() gopacket.ApplicationLayer { return nil }
func (p *opaquePacket) Layers() []gopacket.Layer {
	var retained []gopacket.Layer
	outer := p.NetworkLayer()
	for _, layer := range p.Packet.Layers() {
		if layer == outer {
			retained = append(retained, layer)
			break
		}
		switch layer.(type) {
		case gopacket.LinkLayer, *layers.Dot1Q:
			retained = append(retained, layer)
		}
	}
	return retained
}
func (p *opaquePacket) Layer(kind gopacket.LayerType) gopacket.Layer {
	for _, layer := range p.Layers() {
		if layer.LayerType() == kind {
			return layer
		}
	}
	return nil
}
func (p *opaquePacket) LayerClass(class gopacket.LayerClass) gopacket.Layer {
	for _, layer := range p.Layers() {
		if class.Contains(layer.LayerType()) {
			return layer
		}
	}
	return nil
}
