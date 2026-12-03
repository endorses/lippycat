package source

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalRADIUSPhysicalSourceIsolation(t *testing.T) {
	for _, variant := range []string{"same", "argument", "section", "interface-zero", "epoch", "vlan", "vxlan", "esp"} {
		t.Run(variant, func(t *testing.T) {
			predicate, err := radius.CompilePredicate(radius.PredicateSpec{Kind: radius.PredicateUserName, Value: "alice@example.test", FilterID: "user", FilterRevision: 1})
			require.NoError(t, err)
			source := NewLocalSource(DefaultLocalSourceConfig())
			defer source.radiusProcessor.Close()
			source.ctx = context.Background()
			source.SetApplicationFilter(&radiusSourceFilter{predicate: predicate})
			input := make(chan capture.PacketInfo, 2)
			file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
			require.NoError(t, err)
			defer file.Close()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)

			for i := 0; i < 2; i++ {
				raw, ci, err := reader.ReadPacketData()
				require.NoError(t, err)
				packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
				packet.Metadata().CaptureInfo = ci
				facts := observationscope.Facts{NodeID: "hunter", CaptureEpoch: "pass", InputFile: "same.pcapng", FileArgumentIndexKnown: true, FileSectionIDKnown: true, FileInterfaceIDKnown: true}
				if i == 1 {
					switch variant {
					case "argument":
						facts.FileArgumentIndex = 1
					case "section":
						facts.FileSectionID = 1
					case "interface-zero":
						facts.InterfaceIndexKnown = true
					case "epoch":
						facts.CaptureEpoch = "next"
					}
				}
				scope, err := observationscope.New(facts)
				require.NoError(t, err)
				capture.StampObservationScope(packet, scope)
				if variant == "vlan" || variant == "vxlan" || variant == "esp" {
					id := uint32(7)
					if i == 1 {
						id = 8
					}
					var layer observationscope.Layer
					switch variant {
					case "vlan":
						layer, err = observationscope.NewVLANLayer(0x8100, uint16(id))
					case "vxlan":
						layer, err = observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.1:1234"), netip.MustParseAddrPort("192.0.2.2:4789"), id)
					case "esp":
						layer, err = observationscope.NewESPLayer(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), id)
					}
					require.NoError(t, err)
					prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
					require.NoError(t, err)
					require.NoError(t, capture.StampDerivedEncapsulation(packet, prefix))
				}
				input <- capture.PacketInfo{Packet: packet, LinkType: reader.LinkType(), Interface: "mirror", SourcePath: facts.InputFile, SourceIndex: facts.FileArgumentIndex, SourceInterfaceID: facts.FileInterfaceID, ObservationScope: scope}
			}
			close(input)
			source.batchingWorker(input)
			batch := <-source.Batches()
			want := 2
			if variant != "same" {
				want = 1
			}
			require.Len(t, batch.Envelopes, want)
			require.NotNil(t, batch.Stats.ApplicationFilterRejectedPacketProducts)
			require.EqualValues(t, 2-want, batch.Stats.GetApplicationFilterRejectedPacketProducts())
			require.Zero(t, source.Stats().PacketsDropped)
		})
	}
}
