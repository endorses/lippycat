//go:build cli || all

package dns

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestDNSSniffSelectionUsesDomainGlobSemantics(t *testing.T) {
	previousParser, previousAggregator := dnsParser, dnsAggregator
	previousTracker, previousTunneling := dnsTracker, dnsTunneling
	previousPatterns, previousSink := dnsDomainPatterns, dnsPacketSink
	t.Cleanup(func() {
		dnsParser, dnsAggregator = previousParser, previousAggregator
		dnsTracker, dnsTunneling = previousTracker, previousTunneling
		dnsDomainPatterns, dnsPacketSink = previousPatterns, previousSink
	})
	dnsParser = NewParser()
	dnsTracker, dnsTunneling, dnsPacketSink = nil, nil, nil
	for _, tc := range []struct {
		pattern, hostname string
		want              bool
	}{
		{"EXAMPLE.test.", "example.TEST", true},
		{"*.example.test.", "one.two.example.test", true},
		{"*.example.test", "example.test", false},
		{"a*b*c.", "abcc", true},
		{"example.test", "badexample.test", false},
		{"Ä.example.", "ä.example", false},
		{".", "example.test", false},
	} {
		t.Run(tc.pattern+"/"+tc.hostname, func(t *testing.T) {
			dnsDomainPatterns = []string{tc.pattern}
			dnsAggregator = NewQueryAggregator(10)
			packet, _ := trackerPacket(t, false, false, 42000, []string{tc.hostname}, time.Unix(100, 0))
			processDNSEnvelope(captureadapter.FromPacketInfo(capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeEthernet, Interface: "eth0"}))
			require.Equal(t, tc.want, len(dnsAggregator.GetTopDomains(2)) == 1)
		})
	}
}
