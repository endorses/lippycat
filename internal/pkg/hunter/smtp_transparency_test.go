//go:build hunter || all

package hunter

import (
	"bytes"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNativeSMTPTransparencySelectsReceiverVisibleSubjectWithoutChangingSharedOriginal(t *testing.T) {
	originals, shared := nativeSharedMailOriginals(t, []string{"selected-a", "selected-b"})
	changed := 0
	for i := range originals {
		packet := originals[i].Packet
		tcp := *packet.Layer(layers.LayerTypeTCP).(*layers.TCP)
		payload := bytes.ReplaceAll(tcp.Payload, []byte("Subject: "), []byte(".Subject:"))
		if bytes.Equal(payload, tcp.Payload) {
			continue
		}
		changed++
		// Equal-length wire replacement preserves sequence and coverage geometry.
		require.Equal(t, len(tcp.Payload), len(payload))
		eth := *packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
		ip := *packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		require.NoError(t, tcp.SetNetworkLayerForChecksum(&ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, &eth, &ip, &tcp, gopacket.Payload(payload)))
		next := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
		*next.Metadata() = *packet.Metadata()
		originals[i].Packet = next
	}
	require.Equal(t, 2, changed)
	h := newNativeSharedMailHarness(t, []*management.Filter{{Id: "common", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true}}, nil)
	h.feed(t, originals)
	seen := assertNativeSharedOriginalFacts(t, originals, h.finish(t))
	require.NotEmpty(t, seen)
	for sequence := range shared {
		original := seen[sequence]
		require.NotNil(t, original, "whole shared originals require both decoded subjects")
		metadata := &data.PacketMetadata{}
		require.NoError(t, proto.Unmarshal(original.Metadata.Payload, metadata))
		require.Nil(t, metadata.Email, "shared raw bytes cannot be labeled as a single message")
		require.Equal(t, []string{"common"}, original.InheritedMatchedFilterIDs)
	}
}
