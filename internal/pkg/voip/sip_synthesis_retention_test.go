package voip

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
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

func TestSIPSynthesisCheckedPrefixReservedBeforeRetention(t *testing.T) {
	flow := gopacket.NewFlow(layers.EndpointIPv4, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2})
	payload := []byte("OPTIONS sip:b SIP/2.0\r\nCall-ID: prefix\r\nContent-Length: 0\r\n\r\n")
	layer, err := observationscope.NewVLANLayer(0x8100, 7)
	require.NoError(t, err)
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
	require.NoError(t, err)
	owner := sipretention.New(0, 0)
	base, err := reserveSIPPacket(owner, payload, flow)
	require.NoError(t, err)
	metadata := owner.Snapshot().MetadataBytes
	base.Release()
	annotation, ok := capture.DerivedEncapsulationRetentionBytes(prefix)
	require.True(t, ok)
	required := metadata + annotation + 2*uint64(prefix.RetainedTextBytes())
	for _, short := range []uint64{0, 1} {
		bounded := sipretention.New(0, required-short)
		claim, err := reserveSIPPacket(bounded, payload, flow, prefix)
		if short == 0 {
			require.NoError(t, err)
			require.Equal(t, required, bounded.Snapshot().MetadataBytes)
			claim.Release()
		} else {
			require.ErrorIs(t, err, sipretention.ErrMetadataFull)
		}
		require.Zero(t, bounded.Snapshot().MetadataBytes)
		require.Zero(t, bounded.Snapshot().PayloadBytes)
	}
}
