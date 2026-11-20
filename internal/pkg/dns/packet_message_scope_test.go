package dns

import (
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type messageScopeProvider struct {
	*packetTestProvider
	observed []PacketMessage
}

func (v *messageScopeProvider) SelectDNSMessage(snapshot PacketSelectionSnapshot, message PacketMessage, limit int) (PacketMessageProof, error) {
	// Only immutable descriptors and scalar capture facts are copied. The
	// callback never retains borrowed wire/metadata or original ancillary data.
	v.observed = append(v.observed, PacketMessage{ObservationScope: message.ObservationScope, CheckedEncapsulationScope: message.CheckedEncapsulationScope, CaptureInfo: message.CaptureInfo, TimestampKnown: message.TimestampKnown})
	return v.packetTestProvider.SelectDNSMessage(snapshot, message, limit)
}

func TestPacketMessageCarriesValidatedUDPAndTCPSource(t *testing.T) {
	for _, udp := range []bool{false, true} {
		t.Run(map[bool]string{true: "udp", false: "tcp"}[udp], func(t *testing.T) {
			p, base, _ := newPacketTestOwner(t)
			base.selected[42] = true
			provider := &messageScopeProvider{packetTestProvider: base}
			p.provider = provider
			at := time.Unix(100, 0)
			layer, err := observationscope.NewVLANLayer(0x8100, 7)
			require.NoError(t, err)
			prefix := evidenceScope(t, observationscope.Facts{EncapsulationKnown: true, Layers: []observationscope.Layer{layer}})
			var want observationscope.Scope
			feed := func(packet gopacket.Packet) {
				packet.Metadata().AncillaryData = []any{"private-ancillary"}
				require.NoError(t, capture.StampDerivedEncapsulation(packet, prefix))
				info := nativeDNSInfo(t, packet)
				// Missing names are filled only from the actual source adapter.
				facts := info.ObservationScope.Facts()
				facts.InterfaceName = ""
				facts.CaptureEpoch, facts.ProducerSessionID = "activation", "producer"
				info.ObservationScope = evidenceScope(t, facts)
				info.NativeEncapsulationScope = prefix
				facts.InterfaceName, facts.InputFile = info.Interface, info.SourcePath
				want = evidenceScope(t, facts)
				p.ProcessPacket(info)
			}
			if udp {
				packet, _ := trackerPacket(t, false, false, 42000, []string{"native.test"}, at)
				feed(packet)
			} else {
				frame := nativeDNSFrame(t, false, 7)
				feed(nativeDNSPacket(t, false, 100, true, nil, at))
				feed(nativeDNSPacket(t, false, 101, false, frame[:8], at))
				feed(nativeDNSPacket(t, false, 109, false, frame[8:], at.Add(time.Second)))
			}
			require.Len(t, provider.observed, 1)
			message := provider.observed[0]
			require.Equal(t, want, message.ObservationScope)
			require.Equal(t, prefix, message.CheckedEncapsulationScope)
			require.True(t, message.TimestampKnown)
			wantTime := at
			if !udp {
				wantTime = at.Add(time.Second) // existing completing-segment provenance
			}
			require.Equal(t, wantTime, message.CaptureInfo.Timestamp)
			require.Empty(t, message.CaptureInfo.AncillaryData)
		})
	}
}

func TestQueuedPacketMessageOwnsScopeBudgetAfterStreamRetirement(t *testing.T) {
	p, _, _ := newPacketTestOwner(t)
	message := evidenceMessage(t)
	message.Wire = []byte{1, 2, 3}
	baseCost := uint64(unsafe.Sizeof(packetFrame{})) + uint64(len(message.Wire))
	textCost := uint64(message.ObservationScope.RetainedTextBytes() + message.CheckedEncapsulationScope.RetainedTextBytes())
	require.Positive(t, textCost)
	before := p.Stats().RetainedBytes
	held := uint64(p.available()) - baseCost
	require.True(t, p.reserve(held))
	require.False(t, p.queueFrame(nil, message, 0), "descriptor-only space cannot retain source text")
	require.Nil(t, p.jobs)
	p.release(held)
	require.True(t, p.queueFrame(nil, message, 0))
	frame := p.jobs
	require.Equal(t, before+baseCost+textCost, p.Stats().RetainedBytes)
	message.Wire[0] = 99
	message.ObservationScope = observationscope.Scope{}
	require.Equal(t, byte(1), frame.message.Wire[0])
	require.Equal(t, "edge", frame.message.ObservationScope.NodeID())
	// A detached queued job remains fully charged even without a stream owner.
	p.jobs, p.jobsTail = nil, nil
	frame.message = PacketMessage{}
	p.release(frame.charge)
	require.Equal(t, before, p.Stats().RetainedBytes)
}
