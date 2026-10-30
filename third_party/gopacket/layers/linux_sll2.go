// Copyright 2026 The lippycat Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file in the root of the source tree.

package layers

import (
	"encoding/binary"
	"errors"
	"net"

	"github.com/google/gopacket"
)

// LinuxSLL2 is the Linux cooked capture v2 header defined by libpcap's
// pcap/sll.h. AddrLen is the reported address length; at most eight address
// bytes are stored in the header, even when the reported length is greater.
type LinuxSLL2 struct {
	BaseLayer
	EthernetType   EthernetType
	Reserved       uint16
	InterfaceIndex uint32
	AddrType       uint16
	PacketType     LinuxSLLPacketType
	AddrLen        uint8
	Addr           net.HardwareAddr
}

func (sll *LinuxSLL2) LayerType() gopacket.LayerType  { return LayerTypeLinuxSLL2 }
func (sll *LinuxSLL2) CanDecode() gopacket.LayerClass { return LayerTypeLinuxSLL2 }
func (sll *LinuxSLL2) LinkFlow() gopacket.Flow {
	return gopacket.NewFlow(EndpointMAC, sll.Addr, nil)
}

// NextLayerType conservatively interprets EtherTypes only for known Ethernet,
// loopback and headerless IP hardware. Other cooked hardware can carry a
// different payload format (for example ARPHRD_IEEE80211_RADIOTAP), so a claimed
// EtherType alone is insufficient to decode it. Linux pseudo-protocol numbers
// below the EtherType range are also retained as opaque payload.
func (sll *LinuxSLL2) NextLayerType() gopacket.LayerType {
	switch sll.AddrType {
	case 1, 772, 65534: // ARPHRD_ETHER, ARPHRD_LOOPBACK, ARPHRD_NONE
	default:
		return gopacket.LayerTypePayload
	}
	if sll.EthernetType >= 0x0600 {
		if next := sll.EthernetType.LayerType(); next != 0 {
			return next
		}
	}
	return gopacket.LayerTypePayload
}

func (sll *LinuxSLL2) DecodeFromBytes(data []byte, df gopacket.DecodeFeedback) error {
	*sll = LinuxSLL2{}
	if len(data) < 20 {
		df.SetTruncated()
		return errors.New("Linux SLL2 packet too small")
	}
	if binary.BigEndian.Uint16(data[2:4]) != 0 {
		return errors.New("Linux SLL2 reserved field must be zero")
	}
	sll.EthernetType = EthernetType(binary.BigEndian.Uint16(data[0:2]))
	sll.InterfaceIndex = binary.BigEndian.Uint32(data[4:8])
	sll.AddrType = binary.BigEndian.Uint16(data[8:10])
	sll.PacketType = LinuxSLLPacketType(data[10])
	sll.AddrLen = data[11]
	storedAddrLen := int(sll.AddrLen)
	if storedAddrLen > 8 {
		storedAddrLen = 8
	}
	sll.Addr = net.HardwareAddr(data[12 : 12+storedAddrLen])
	sll.BaseLayer = BaseLayer{data[:20], data[20:]}
	return nil
}

// SerializeTo writes a cooked v2 header. FixLengths infers short address lengths
// from Addr, but preserves lengths greater than eight: those represent a longer
// original hardware address whose stored prefix is only eight bytes.
func (sll *LinuxSLL2) SerializeTo(b gopacket.SerializeBuffer, opts gopacket.SerializeOptions) error {
	if sll.Reserved != 0 {
		return errors.New("Linux SLL2 reserved field must be zero")
	}
	if sll.PacketType > 255 {
		return errors.New("Linux SLL2 packet type exceeds one byte")
	}
	if len(sll.Addr) > 8 {
		return errors.New("Linux SLL2 stored address exceeds eight bytes")
	}
	addrLen := sll.AddrLen
	if opts.FixLengths && addrLen <= 8 {
		addrLen = uint8(len(sll.Addr))
	}
	storedAddrLen := int(addrLen)
	if storedAddrLen > 8 {
		storedAddrLen = 8
	}
	if len(sll.Addr) != storedAddrLen {
		return errors.New("Linux SLL2 address length does not match stored address")
	}
	data, err := b.PrependBytes(20)
	if err != nil {
		return err
	}
	for i := range data {
		data[i] = 0
	}
	binary.BigEndian.PutUint16(data[0:2], uint16(sll.EthernetType))
	binary.BigEndian.PutUint32(data[4:8], sll.InterfaceIndex)
	binary.BigEndian.PutUint16(data[8:10], sll.AddrType)
	data[10] = byte(sll.PacketType)
	data[11] = addrLen
	copy(data[12:20], sll.Addr)
	if opts.FixLengths {
		sll.AddrLen = addrLen
	}
	return nil
}

func decodeLinuxSLL2(data []byte, p gopacket.PacketBuilder) error {
	sll := &LinuxSLL2{}
	if err := sll.DecodeFromBytes(data, p); err != nil {
		return err
	}
	p.AddLayer(sll)
	p.SetLinkLayer(sll)
	return p.NextDecoder(sll.NextLayerType())
}
