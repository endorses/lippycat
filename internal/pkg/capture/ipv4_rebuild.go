package capture

import (
	"encoding/binary"
	"errors"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// The generic IPv4 serializer rounds options to their minimal padded length.
// Reassembly must preserve the first fragment's complete header, including extra
// EOL padding, rather than taking a later fragment's shorter header.
type ipv4ReassemblySerializer struct{ *layers.IPv4 }

func (ip ipv4ReassemblySerializer) SerializeTo(buffer gopacket.SerializeBuffer, options gopacket.SerializeOptions) error {
	if ip.IPv4 == nil || ip.IHL < 5 || ip.IHL > 15 || ip.SrcIP.To4() == nil || ip.DstIP.To4() == nil {
		return errors.New("invalid reassembled IPv4 header")
	}
	if err := validateIPv4Options(ip.IPv4); err != nil {
		return err
	}
	headerSize := int(ip.IHL) * 4
	if len(buffer.Bytes()) > IPv4MaximumSize-headerSize {
		return errors.New("reassembled IPv4 packet exceeds maximum length")
	}
	totalLength := ip.Length
	if options.FixLengths {
		totalLength = uint16(headerSize + len(buffer.Bytes()))
	}
	header, err := buffer.PrependBytes(headerSize)
	if err != nil {
		return err
	}
	clear(header)
	if len(ip.Contents) == headerSize {
		copy(header, ip.Contents)
	} else {
		cursor := 20
		for _, option := range ip.Options {
			header[cursor] = option.OptionType
			if option.OptionType == 0 || option.OptionType == 1 {
				cursor++
			} else {
				header[cursor+1] = option.OptionLength
				copy(header[cursor+2:], option.OptionData)
				cursor += int(option.OptionLength)
			}
		}
		copy(header[cursor:], ip.Padding)
	}
	header[0], header[1] = ip.Version<<4|ip.IHL, ip.TOS
	binary.BigEndian.PutUint16(header[2:], totalLength)
	binary.BigEndian.PutUint16(header[4:], ip.Id)
	binary.BigEndian.PutUint16(header[6:], uint16(ip.Flags)<<13|ip.FragOffset)
	header[8], header[9] = ip.TTL, byte(ip.Protocol)
	copy(header[12:16], ip.SrcIP.To4())
	copy(header[16:20], ip.DstIP.To4())
	checksum := ip.Checksum
	if options.ComputeChecksums {
		header[10], header[11] = 0, 0
		var sum uint32
		for i := 0; i < headerSize; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(header[i:]))
		}
		for sum>>16 != 0 {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		checksum = ^uint16(sum)
	}
	binary.BigEndian.PutUint16(header[10:], checksum)
	return nil
}
