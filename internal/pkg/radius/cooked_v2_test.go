package radius

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestCookedV2RADIUSUsesDecodedNetworkOffset(t *testing.T) {
	f, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	raw, ci, err := r.ReadPacketData()
	require.NoError(t, err)
	original, outcome, err := DecodePacket(raw, r.LinkType(), ci, CaptureScope{}, Identity{}, 19120)
	require.NoError(t, err)
	require.Equal(t, OutcomeValid, outcome)
	packet := gopacket.NewPacket(raw, r.LinkType(), gopacket.Default)
	ethernet, ok := packet.LinkLayer().(*layers.Ethernet)
	require.True(t, ok)
	cooked := make([]byte, 20)
	binary.BigEndian.PutUint16(cooked[:2], uint16(ethernet.EthernetType))
	binary.BigEndian.PutUint32(cooked[4:8], 123456)
	binary.BigEndian.PutUint16(cooked[8:10], 1)
	cooked = append(cooked, ethernet.LayerPayload()...)
	before := append([]byte(nil), cooked...)
	ci.CaptureLength, ci.Length, ci.InterfaceIndex = len(cooked), len(cooked), 7
	o, outcome, err := DecodePacket(cooked, layers.LinkTypeLinuxSLL2, ci, CaptureScope{}, Identity{}, 19120)
	require.NoError(t, err)
	require.Equal(t, OutcomeValid, outcome)
	require.Equal(t, original.Message.Raw, o.Message.Raw)
	require.Equal(t, original.Endpoints, o.Endpoints)
	require.Equal(t, layers.LinkTypeLinuxSLL2, o.Capture.LinkType)
	require.Equal(t, before, o.Packet)
	require.Equal(t, before, cooked)
	require.EqualValues(t, 123456, binary.BigEndian.Uint32(o.Packet[4:8]), "the cooked-host ifindex remains in the preserved frame independently of the file IDB")
	require.Equal(t, 7, ci.InterfaceIndex)
}
