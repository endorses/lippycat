package eventanalysis

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestSelectedNativeTCPDNSLeavesIndependentPacketAnalysis(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 32)
	t.Cleanup(r.Close)
	at := time.Unix(100, 123456789)
	payload := canonicalDNSPayload(t, 42, "selected.test", false)
	frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(payload))), payload...)
	physical := tcpPacket(t, 42000, 53, 101, false, frame, at)
	sourceScope, err := observationscope.New(observationscope.Facts{NodeID: "node", InterfaceName: "capture0", CaptureEpoch: "pass-one", InputFile: "local.pcap"})
	require.NoError(t, err)
	checkedScope, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	physical.SourcePath, physical.ObservationScope = "local.pcap", sourceScope
	require.NoError(t, r.ObserveSelectedNativeTCPDNS(Source{
		NodeID: "node", CaptureSource: "native", CaptureScope: events.CaptureScopeFiltered, Partial: true,
	}, physical, dns.PacketMessage{
		Metadata: dns.NewParser().ParseRaw(payload), Generation: 1, TimestampKnown: true,
		ObservationScope: sourceScope, CheckedEncapsulationScope: checkedScope,
		CaptureInfo: gopacket.CaptureInfo{Timestamp: at},
	}, at.Add(time.Hour)))

	local := Source{NodeID: "node", CaptureSource: "native", NativeTCPDNSCompleted: true}
	require.NoError(t, r.ObservePacket(local, physical))
	// A second producer's original remains eligible for ordinary analysis.
	remote := Source{NodeID: "node", CaptureSource: "distributed"}
	require.NoError(t, r.ObservePacket(remote, tcpPacket(t, 42000, 53, 101, false, frame, at)))
	r.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))

	var counts = make(map[string]int)
	for _, ev := range sink.events {
		if dnsEvent, ok := ev.(events.DNSEvent); ok {
			env := dnsEvent.Envelope()
			counts[env.Provenance.CaptureSource]++
			require.Equal(t, "selected.test", dnsEvent.Query)
			require.True(t, at.Equal(env.Timestamp))
			require.True(t, events.HasValidDeliveryIdentity(env))
			if env.Provenance.CaptureSource == "native" {
				require.Equal(t, sourceScope, env.Provenance.ObservationScope)
				require.Equal(t, events.CaptureScopeFiltered, env.CaptureScope)
				require.True(t, env.Partial)
			}
		}
	}
	require.Equal(t, map[string]int{"native": 1, "distributed": 1}, counts)
}
