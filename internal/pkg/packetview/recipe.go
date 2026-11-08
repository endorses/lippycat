// Package packetview derives bounded local analysis views from original capture
// bytes. A recipe describes interpretation; it grants no selection authority.
package packetview

import (
	"errors"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const Version uint32 = 1
const MaxSteps = 16

type Kind uint8

const (
	VXLAN Kind = iota + 1
	ESPNULL
)

type Step struct {
	Kind        Kind
	Protocol    uint8
	InnerLength uint32
}

type Recipe struct {
	Version uint32
	Steps   []Step
}

func (r Recipe) Clone() Recipe { r.Steps = append([]Step(nil), r.Steps...); return r }
func (r Recipe) Validate() error {
	if r.Version != Version {
		return errors.New("unsupported packet view recipe version")
	}
	if len(r.Steps) > MaxSteps {
		return errors.New("packet view recipe exceeds encapsulation depth")
	}
	for i, step := range r.Steps {
		switch step.Kind {
		case VXLAN:
			if step.Protocol != 0 || step.InnerLength != 0 {
				return fmt.Errorf("packet view VXLAN step %d has unrelated fields", i)
			}
		case ESPNULL:
			if (step.Protocol != uint8(layers.IPProtocolTCP) && step.Protocol != uint8(layers.IPProtocolUDP)) || step.InnerLength == 0 {
				return fmt.Errorf("invalid packet view ESP step %d", i)
			}
		default:
			return fmt.Errorf("unsupported packet view operation at step %d", i)
		}
	}
	return nil
}

type Status uint8

const (
	Terminal Status = iota
	Opaque
	DepthExceeded
)

type View struct {
	Packet   gopacket.Packet
	LinkType layers.LinkType
	Status   Status
}

// StatusOf reports the explicit semantic fence installed by Apply. Ordinary
// independently constructed packets retain their existing terminal behavior.
func StatusOf(packet gopacket.Packet) Status {
	if view, ok := packet.(*opaquePacket); ok {
		return view.status
	}
	if packet != nil && packet.Metadata() != nil {
		for _, item := range packet.Metadata().AncillaryData {
			if stamp, ok := item.(StatusStamp); ok {
				return stamp.status
			}
		}
	}
	return Terminal
}

// Apply validates and replays a producer's bounded interpretation recipe. It
// never learns associations or refreshes capture/authorization state. Returned
// packet data may borrow original; keep it immutable through the consumer life.
func Apply(original []byte, link layers.LinkType, recipe Recipe) (View, error) {
	if err := recipe.Validate(); err != nil {
		return View{}, err
	}
	view := DecodeOuter(original, link)
	allocated := false
	borrowedDerived := false
	for i, step := range recipe.Steps {
		if view.Status == DepthExceeded {
			return View{}, fmt.Errorf("packet view step %d exceeds decoder depth", i)
		}
		var err error
		switch step.Kind {
		case VXLAN:
			view, err = extractVXLAN(view)
			borrowedDerived = allocated
		case ESPNULL:
			view, err = rewriteESP(view, step)
			allocated, borrowedDerived = true, false
		}
		if err != nil {
			return View{}, fmt.Errorf("packet view step %d: %w", i, err)
		}
	}
	if borrowedDerived {
		// An extracted frame must not retain an otherwise unreachable rewritten
		// outer allocation. Keep owned derived storage equal to its charged
		// payload extent; extraction directly from original still shares it.
		data := make([]byte, len(view.Packet.Data()))
		copy(data, view.Packet.Data())
		previous := view.Packet
		view = DecodeOuter(data, view.LinkType)
		copyCapture(view.Packet, previous)
	}
	if view.Status == Opaque && len(recipe.Steps) == MaxSteps {
		view.Status = DepthExceeded
	}
	view = fence(view)
	return view, nil
}
