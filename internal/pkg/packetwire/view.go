package packetwire

import (
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

func RecipeFromProto(value *data.PacketViewRecipe) (packetview.Recipe, error) {
	if value == nil {
		return packetview.Recipe{}, fmt.Errorf("missing packet view recipe")
	}
	if len(value.ProtoReflect().GetUnknown()) != 0 || len(value.Steps) > packetview.MaxSteps {
		return packetview.Recipe{}, fmt.Errorf("invalid packet view recipe fields")
	}
	recipe := packetview.Recipe{Version: value.Version, Steps: make([]packetview.Step, len(value.Steps))}
	for i, step := range value.Steps {
		if step == nil || len(step.ProtoReflect().GetUnknown()) != 0 || step.Protocol > math.MaxUint8 {
			return packetview.Recipe{}, fmt.Errorf("invalid packet view step %d", i)
		}
		var kind packetview.Kind
		switch step.Kind {
		case data.PacketViewStep_VXLAN_EXTRACT:
			kind = packetview.VXLAN
		case data.PacketViewStep_ESP_NULL_REWRITE:
			kind = packetview.ESPNULL
		default:
			return packetview.Recipe{}, fmt.Errorf("invalid packet view step kind %d", step.Kind)
		}
		recipe.Steps[i] = packetview.Step{Kind: kind, Protocol: uint8(step.Protocol), InnerLength: step.InnerLength}
	}
	return recipe, recipe.Validate()
}

func RecipeToProto(recipe packetview.Recipe) (*data.PacketViewRecipe, error) {
	if err := recipe.Validate(); err != nil {
		return nil, err
	}
	value := &data.PacketViewRecipe{Version: recipe.Version, Steps: make([]*data.PacketViewStep, len(recipe.Steps))}
	for i, step := range recipe.Steps {
		kind := data.PacketViewStep_VXLAN_EXTRACT
		if step.Kind == packetview.ESPNULL {
			kind = data.PacketViewStep_ESP_NULL_REWRITE
		}
		value.Steps[i] = &data.PacketViewStep{Kind: kind, Protocol: uint32(step.Protocol), InnerLength: step.InnerLength}
	}
	return value, nil
}

// AnalysisPacket replays supplied observation steps without consulting local
// configuration or authority. A malformed supplied recipe never falls back.
func AnalysisPacket(value *data.CapturedPacket) (gopacket.Packet, error) {
	if err := RejectOfflineProvenancePacket(value); err != nil {
		return nil, err
	}
	return analysisPacket(value)
}

func analysisPacket(value *data.CapturedPacket) (gopacket.Packet, error) {
	if value == nil {
		return nil, fmt.Errorf("nil captured packet")
	}
	var packet gopacket.Packet
	if value.PacketViewRecipe == nil {
		packet = gopacket.NewPacket(value.Data, layers.LinkType(value.LinkType), gopacket.Default)
	} else {
		if uint64(value.CaptureLength) != uint64(len(value.Data)) || value.OriginalLength < value.CaptureLength {
			return nil, fmt.Errorf("original packet capture lengths are inconsistent")
		}
		recipe, err := RecipeFromProto(value.PacketViewRecipe)
		if err != nil {
			return nil, err
		}
		view, err := packetview.Apply(value.Data, layers.LinkType(value.LinkType), recipe)
		if err != nil {
			return nil, fmt.Errorf("apply packet view recipe: %w", err)
		}
		packet = view.Packet
	}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(0, value.TimestampNs), CaptureLength: int(value.CaptureLength), Length: int(value.OriginalLength), InterfaceIndex: int(value.InterfaceIndex)}
	if value.PacketViewRecipe != nil {
		ci.CaptureLength, ci.Length = len(packet.Data()), len(packet.Data())
	}
	status := packetview.StatusOf(packet)
	packet.Metadata().CaptureInfo = ci
	packetview.StampStatus(packet, status)
	return packet, nil
}

// AnalysisCapturedPacket is a detached projection for legacy analyzer APIs.
// The physical packet and committed recipe are never mutated by projection.
func AnalysisCapturedPacket(value *data.CapturedPacket) (*data.CapturedPacket, error) {
	if err := RejectOfflineProvenancePacket(value); err != nil {
		return nil, err
	}
	if value == nil {
		return nil, fmt.Errorf("nil captured packet")
	}
	if value.PacketViewRecipe == nil {
		return value, nil
	}
	recipe, err := RecipeFromProto(value.PacketViewRecipe)
	if err != nil {
		return nil, err
	}
	view, err := packetview.Apply(value.Data, layers.LinkType(value.LinkType), recipe)
	if err != nil {
		return nil, err
	}
	if view.Status != packetview.Terminal {
		return nil, fmt.Errorf("packet view is opaque")
	}
	// Do not copy protobuf's internal synchronization state.
	out := proto.Clone(value).(*data.CapturedPacket)
	out.Data, out.LinkType = view.Packet.Data(), uint32(view.LinkType)
	out.CaptureLength, out.OriginalLength = uint32(len(out.Data)), uint32(len(out.Data))
	out.PacketViewRecipe = nil
	return out, nil
}

func ValidateBatchPacketViews(batch *data.PacketBatch, selected uint32) error {
	if err := RejectOfflineProvenanceBatch(batch); err != nil {
		return err
	}
	profile, err := NormalizePacketViewProfile(selected)
	if err != nil {
		return err
	}
	if batch == nil {
		return nil
	}
	for i, packet := range batch.Packets {
		if err := validatePacketView(packet, profile); err != nil {
			return fmt.Errorf("packet %d recipe: %w", i, err)
		}
	}
	return nil
}

func validatePacketView(packet *data.CapturedPacket, profile uint32) error {
	if packet.GetPacketViewRecipe() == nil {
		return nil
	}
	if profile != OriginalPacketViewProfile {
		return ErrPacketViewUnsupported
	}
	_, err := analysisPacket(packet)
	return err
}
