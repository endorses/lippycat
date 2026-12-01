//go:build hunter || all

package hunt

import (
	"context"
	"math"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func attributionMediaPacket(t *testing.T, iface string, at time.Time) capture.PacketInfo {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 30000, DstPort: 20000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp,
		gopacket.Payload([]byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78})))
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes())}
	return capture.PacketInfo{Packet: packet, Interface: iface, LinkType: layers.LinkTypeRaw}
}

func TestVoIPProtocolPassAttributionRetainsRunCountersAcrossRebuild(t *testing.T) {
	for _, scoped := range []bool{false, true} {
		name := "single"
		if scoped {
			name = "scoped"
		}
		t.Run(name, func(t *testing.T) {
			h := protocolPassHunter(t)
			config := hunter.Config{Interfaces: []string{"eth0"}}
			if scoped {
				config.Interfaces = append(config.Interfaces, "eth1")
				config.VoIPInterfaceDomains = map[string]mediaadmission.DomainID{"eth0": 1, "eth1": 2}
			}
			factory := hunterVoIPProtocolPassFactory(config, voip.WithSIPRetention(*voip.DefaultConfig()), voip.CapturePolicies{})
			collector := h.GetStatsCollector()
			epoch := collector.CounterSnapshot().Epoch
			require.NotEmpty(t, epoch)
			var previous forwarding.PacketProcessor
			for passIndex := 0; passIndex < 2; passIndex++ {
				pass, err := factory(t.Context(), h)
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, pass.Close()) })
				if previous != nil {
					require.NotSame(t, previous, pass.Processor)
				}
				previous = pass.Processor
				// This is the actual initial/native event-path installation seam;
				// no forwarding packet loop polls the processor's local snapshot.
				h.SetPacketProcessor(pass.Processor)
				pass.Start()
				before := collector.CounterSnapshot()
				require.Equal(t, uint64(passIndex*(len(config.Interfaces)+1)), before.RTPUnresolved)
				for _, iface := range config.Interfaces {
					require.False(t, pass.Processor.ProcessPacket(attributionMediaPacket(t, iface, time.Unix(100+int64(passIndex), 0))))
				}
				// The final media outcome is observable before another packet,
				// forwarding seal, or legacy attribution snapshot is requested.
				after := collector.CounterSnapshot()
				expected := uint64(passIndex*(len(config.Interfaces)+1) + len(config.Interfaces))
				require.Equal(t, epoch, after.Epoch)
				require.Equal(t, expected, after.RTPUnresolved)
				require.Zero(t, after.RTPAmbiguous)
				require.Equal(t, expected, after.IdentityInheritanceSuppressed)
				require.False(t, after.Saturated)

				// A later transport's ordinary binding must not replay the local
				// history, overwrite this run's count, or install a second recorder.
				manager, err := forwarding.NewChecked(forwarding.Config{BatchSink: func(*pipeline.PacketBatch) error { return nil }}, collector, nil, t.Context(), nil)
				require.NoError(t, err)
				// A packet producer makes admission counters available before
				// it seals any packet products.
				after.SelectedPacketProductsKnown = true
				after.PrequeueBoundaryRefusedPacketProductsKnown = true
				after.ShutdownDiscardedPacketProductsKnown = true
				after.ManagerRetirementDiscardedPacketProductsKnown = true
				after.ForwardingMetadataEncodingErrorPacketProductsKnown = true
				require.Equal(t, after, collector.CounterSnapshot())
				manager.SetPacketProcessor(pass.Processor)
				manager.SetPacketProcessor(pass.Processor)
				require.Equal(t, after, collector.CounterSnapshot())
				require.False(t, pass.Processor.ProcessPacket(attributionMediaPacket(t, "eth0", time.Unix(100+int64(passIndex), 0))))
				after = collector.CounterSnapshot()
				require.Equal(t, expected+1, after.RTPUnresolved)
				require.Equal(t, expected+1, after.IdentityInheritanceSuppressed)
				require.Equal(t, epoch, after.Epoch)
				local := pass.Processor.(interface {
					RTPAttributionStats() voip.RTPAttributionStats
				}).RTPAttributionStats()
				require.Equal(t, voip.RTPAttributionStats{OwnershipUnresolved: uint64(len(config.Interfaces) + 1), InheritanceSuppressed: uint64(len(config.Interfaces) + 1)}, local)
				require.Equal(t, local, pass.Processor.(interface {
					RTPAttributionStats() voip.RTPAttributionStats
				}).RTPAttributionStats())
				require.Equal(t, after, collector.CounterSnapshot(), "legacy snapshot reads must not recount")
				require.NoError(t, manager.Close())
				require.NoError(t, pass.Processor.(interface{ FinishCapture(context.Context) error }).FinishCapture(t.Context()))
				require.NoError(t, pass.Close())
				require.Equal(t, after, collector.CounterSnapshot(), "joining the finite owner must not recount or reset attribution")
			}
		})
	}
}

func TestScopedRTPAttributionSnapshotSaturatesIndependentFields(t *testing.T) {
	for _, field := range []string{"unresolved", "ambiguous", "suppressed"} {
		t.Run(field, func(t *testing.T) {
			left := voip.RTPAttributionStats{OwnershipUnresolved: 2, OwnershipAmbiguous: 3, InheritanceSuppressed: 4}
			right := voip.RTPAttributionStats{OwnershipUnresolved: 5, OwnershipAmbiguous: 6, InheritanceSuppressed: 7}
			switch field {
			case "unresolved":
				left.OwnershipUnresolved, right.OwnershipUnresolved = math.MaxUint64-1, 1
			case "ambiguous":
				left.OwnershipAmbiguous, right.OwnershipAmbiguous = math.MaxUint64-1, 1
			case "suppressed":
				left.InheritanceSuppressed, right.InheritanceSuppressed = math.MaxUint64-1, 1
			}
			exact := sumRTPAttributionStats(left, right)
			require.False(t, exact.CountersSaturated, "exact MaxUint64 remains exact")
			overflow := sumRTPAttributionStats(exact, right)
			require.True(t, overflow.CountersSaturated)
			switch field {
			case "unresolved":
				require.Equal(t, uint64(math.MaxUint64), overflow.OwnershipUnresolved)
				require.Equal(t, uint64(15), overflow.OwnershipAmbiguous)
				require.Equal(t, uint64(18), overflow.InheritanceSuppressed)
			case "ambiguous":
				require.Equal(t, uint64(12), overflow.OwnershipUnresolved)
				require.Equal(t, uint64(math.MaxUint64), overflow.OwnershipAmbiguous)
				require.Equal(t, uint64(18), overflow.InheritanceSuppressed)
			case "suppressed":
				require.Equal(t, uint64(12), overflow.OwnershipUnresolved)
				require.Equal(t, uint64(15), overflow.OwnershipAmbiguous)
				require.Equal(t, uint64(math.MaxUint64), overflow.InheritanceSuppressed)
			}
			require.Equal(t, overflow, sumRTPAttributionStats(overflow, voip.RTPAttributionStats{}))
		})
	}
	child := voip.RTPAttributionStats{CountersSaturated: true}
	require.True(t, sumRTPAttributionStats(voip.RTPAttributionStats{}, child).CountersSaturated)
	require.True(t, sumRTPAttributionStats(child, voip.RTPAttributionStats{}).CountersSaturated)
}
