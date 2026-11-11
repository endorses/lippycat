package capture

import (
	"context"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
	"time"
)

func TestOfflineObservationHandoffIncludesExcludedProgressAndFinalTail(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	excluded := securityFragment(0, false, "excluded")
	excluded.Id = 456
	excluded.Protocol = layers.IPProtocolTCP
	start := time.Unix(100, 0).UTC()
	path := writeSafetyPCAP(t, []safetyRecord{{frames[0], start}, {serializeSafetyIPv4(t, excluded), start.Add(time.Hour)}, {frames[1], start.Add(time.Second)}, {serializeSafetyIPv4(t, excluded), start.Add(2 * time.Hour)}})
	var mu sync.Mutex
	var final time.Time
	var finalKnown bool
	var got []PacketInfo
	require.NoError(t, RunOfflineSourceOrderStream(t.Context(), []string{path}, "ip proto 17", CaptureOptions{OnOfflineObservationComplete: func(at time.Time, known bool) { mu.Lock(); defer mu.Unlock(); final, finalKnown = at, known }}, func(_ context.Context, packets <-chan PacketInfo) error {
		for info := range packets {
			got = append(got, info)
		}
		return nil
	}))
	require.Len(t, got, 2)
	require.True(t, got[0].ObservationTimeKnown)
	require.Equal(t, start, got[0].ObservationTime)
	require.Equal(t, start.Add(time.Hour), got[1].ObservationTime)
	require.Equal(t, start.Add(time.Second), got[1].Packet.Metadata().Timestamp, "admission clock never rewrites a timed physical record")
	mu.Lock()
	defer mu.Unlock()
	require.True(t, finalKnown)
	require.Equal(t, start.Add(2*time.Hour), final)
}
