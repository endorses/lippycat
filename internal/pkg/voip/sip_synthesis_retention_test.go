package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSIPSynthesisPrechargeAndExactImmutableBacking(t *testing.T) {
	flow := gopacket.NewFlow(layers.EndpointIPv4, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2})
	payload := []byte("INVITE sip:b SIP/2.0\r\nCall-ID: synthesized\r\nContent-Length: 0\r\n\r\n")
	owner := sipretention.New(0, 0)
	lease, err := reserveSIPPacket(owner, payload, flow)
	require.NoError(t, err)
	info, ok := buildSIPPacketInfo(payload, "10.0.0.1:5060", "10.0.0.2:5060", flow, time.Unix(10, 0))
	require.True(t, ok)
	require.EqualValues(t, len(info.Packet.Data()), owner.Snapshot().PayloadBytes)
	require.Equal(t, len(info.Packet.Data()), cap(info.Packet.Data()))
	require.Equal(t, payload, info.Packet.ApplicationLayer().Payload())
	lease.Release()
	require.Zero(t, owner.Snapshot().PayloadBytes)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	limited := sipretention.New(uint64(len(info.Packet.Data())-1), 0)
	_, err = reserveSIPPacket(limited, payload, flow)
	require.ErrorIs(t, err, sipretention.ErrPayloadFull)
	require.Zero(t, limited.Snapshot().PayloadBytes)
	require.Zero(t, limited.Snapshot().MetadataBytes)
}
