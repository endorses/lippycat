package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Temporary ordering formats store a bounded recipe, including presence for an
// original with no transformation steps. This is not a wire or archive format.
const offlineSortRecipeBytes = 8 + 8*packetview.MaxSteps

func putOfflineSortRecipe(dst []byte, recipe *packetview.Recipe) error {
	clear(dst)
	if recipe == nil {
		return nil
	}
	if err := recipe.Validate(); err != nil {
		return err
	}
	dst[0], dst[1] = 1, byte(len(recipe.Steps))
	binary.LittleEndian.PutUint32(dst[4:], recipe.Version)
	for i, step := range recipe.Steps {
		at := 8 + 8*i
		dst[at], dst[at+1] = byte(step.Kind), step.Protocol
		binary.LittleEndian.PutUint32(dst[at+4:], step.InnerLength)
	}
	return nil
}

func readOfflineSortRecipe(src []byte) (*packetview.Recipe, error) {
	if src[0] == 0 {
		for _, b := range src {
			if b != 0 {
				return nil, errors.New("invalid absent offline packet view recipe")
			}
		}
		return nil, nil
	}
	if src[0] != 1 || int(src[1]) > packetview.MaxSteps || src[2] != 0 || src[3] != 0 {
		return nil, errors.New("invalid offline packet view recipe")
	}
	recipe := &packetview.Recipe{Version: binary.LittleEndian.Uint32(src[4:]), Steps: make([]packetview.Step, int(src[1]))}
	for i := 0; i < packetview.MaxSteps; i++ {
		at := 8 + 8*i
		if src[at+2] != 0 || src[at+3] != 0 {
			return nil, errors.New("invalid offline packet view recipe reserved bytes")
		}
		if i < len(recipe.Steps) {
			recipe.Steps[i] = packetview.Step{Kind: packetview.Kind(src[at]), Protocol: src[at+1], InnerLength: binary.LittleEndian.Uint32(src[at+4:])}
		} else {
			for _, b := range src[at : at+8] {
				if b != 0 {
					return nil, errors.New("invalid offline packet view recipe padding")
				}
			}
		}
	}
	if err := recipe.Validate(); err != nil {
		return nil, err
	}
	return recipe, nil
}

// Restore the producer's interpretation, rather than decoding stored analysis
// bytes as a new physical frame. In particular, an opaque zero-step ESP record
// must remain fenced on replay. Validate against the separately indexed view.
func restoreOfflineOriginal(info *PacketInfo, physical []byte, link layers.LinkType, ci gopacket.CaptureInfo, recipe *packetview.Recipe) error {
	if recipe == nil {
		return nil
	}
	record, err := NewOriginalRecord(physical, link, ci, *recipe)
	if err != nil {
		return err
	}
	view, err := packetview.Apply(record.Data(), link, *recipe)
	if err != nil {
		return err
	}
	if view.LinkType != info.LinkType || !bytes.Equal(view.Packet.Data(), info.Packet.Data()) {
		return errors.New("offline packet view differs from indexed analysis bytes")
	}
	view.Packet.Metadata().CaptureInfo = info.Packet.Metadata().CaptureInfo
	info.Packet, info.Original = view.Packet, record
	StampOriginalRecord(info.Packet, record)
	if info.Provenance != nil {
		info.Provenance.EffectiveCapture = info.Packet.Metadata().CaptureInfo
	}
	return nil
}

func (k *offlineSortKey) setOriginal(record *OriginalRecord, offset uint64) error {
	if record == nil {
		return putOfflineSortRecipe(k[104:104+offlineSortRecipeBytes], nil)
	}
	ci := record.CaptureInfo()
	if record.LinkType() > 65535 || len(record.Data()) > offlineMaxPacketBytes || ci.CaptureLength < 0 || ci.Length < ci.CaptureLength || uint64(ci.Length) > 1<<32-1 || uint64(ci.InterfaceIndex) > 1<<32-1 {
		return errors.New("invalid offline ordering original record")
	}
	binary.LittleEndian.PutUint64(k[64:], offset)
	binary.LittleEndian.PutUint32(k[72:], uint32(len(record.Data())))
	binary.LittleEndian.PutUint32(k[76:], uint32(ci.Length))
	binary.LittleEndian.PutUint32(k[80:], uint32(ci.InterfaceIndex))
	binary.LittleEndian.PutUint32(k[84:], uint32(record.LinkType()))
	binary.LittleEndian.PutUint64(k[88:], uint64(ci.Timestamp.Unix()))
	binary.LittleEndian.PutUint32(k[96:], uint32(ci.Timestamp.Nanosecond()))
	binary.LittleEndian.PutUint32(k[100:], crc32.ChecksumIEEE(record.Data()))
	recipe := record.Recipe()
	return putOfflineSortRecipe(k[104:104+offlineSortRecipeBytes], &recipe)
}

func (k offlineSortKey) restoreOriginal(info *PacketInfo, raw io.ReaderAt, rawBytes uint64) error {
	recipe, err := readOfflineSortRecipe(k[104 : 104+offlineSortRecipeBytes])
	if err != nil {
		return err
	}
	for _, b := range k[240:248] {
		if b != 0 {
			return errors.New("invalid offline ordering view padding")
		}
	}
	for _, b := range k[252:] {
		if b != 0 {
			return errors.New("invalid offline ordering key padding")
		}
	}
	if recipe == nil {
		for _, b := range k[64:104] {
			if b != 0 {
				return errors.New("offline original metadata without recipe")
			}
		}
		return nil
	}
	offset := binary.LittleEndian.Uint64(k[64:])
	length := uint64(binary.LittleEndian.Uint32(k[72:]))
	wire := binary.LittleEndian.Uint32(k[76:])
	link := layers.LinkType(binary.LittleEndian.Uint32(k[84:]))
	ns := binary.LittleEndian.Uint32(k[96:])
	if length > offlineMaxPacketBytes || offset > rawBytes || length > rawBytes-offset || uint64(wire) < length || link > 65535 || ns >= 1e9 {
		return errors.New("invalid offline ordering original metadata")
	}
	physical := make([]byte, int(length))
	if _, err := raw.ReadAt(physical, int64(offset)); err != nil {
		return fmt.Errorf("read offline ordering original record: %w", err)
	}
	if crc32.ChecksumIEEE(physical) != binary.LittleEndian.Uint32(k[100:]) {
		return errors.New("offline ordering original checksum mismatch")
	}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(int64(binary.LittleEndian.Uint64(k[88:])), int64(ns)).UTC(), CaptureLength: int(length), Length: int(wire), InterfaceIndex: int(binary.LittleEndian.Uint32(k[80:]))}
	return restoreOfflineOriginal(info, physical, link, ci, recipe)
}
