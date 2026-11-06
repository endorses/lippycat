//go:build hunter || all

package dns

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/stretchr/testify/require"
)

func TestDNSProcessorSelectsCanonicalDomainFromWire(t *testing.T) {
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
	} {
		t.Run(tc.pattern+"/"+tc.hostname, func(t *testing.T) {
			processor, err := NewProcessor(nil, ProcessorConfig{DomainPatterns: []string{tc.pattern}})
			require.NoError(t, err)
			t.Cleanup(processor.Stop)
			packet, _ := trackerPacket(t, false, false, 42000, []string{tc.hostname}, time.Unix(100, 0))
			require.Equal(t, tc.want, processor.ProcessPacket(capture.PacketInfo{Packet: packet, Interface: "eth0"}))
		})
	}
}

func TestDNSProcessorRejectsInvalidPatternBeforeTrackingStarts(t *testing.T) {
	for _, pattern := range []string{".", "", "bad\x00name", string([]byte{0xff})} {
		processor, err := NewProcessor(nil, ProcessorConfig{TrackQueries: true, DomainPatterns: []string{"*.example.test", pattern}})
		require.Error(t, err)
		require.Nil(t, processor)
	}
}
